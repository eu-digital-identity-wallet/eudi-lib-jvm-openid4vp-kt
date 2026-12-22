/*
 * Copyright (c) 2023-2026 European Commission
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package eu.europa.ec.eudi.openid4vp.internal.request

import com.nimbusds.jose.JOSEException
import com.nimbusds.jose.JOSEObjectType
import com.nimbusds.jose.JWSHeader
import com.nimbusds.jose.jwk.AsymmetricJWK
import com.nimbusds.jose.jwk.JWK
import com.nimbusds.jose.jwk.source.ImmutableJWKSet
import com.nimbusds.jose.proc.*
import com.nimbusds.jose.shaded.gson.Gson
import com.nimbusds.jose.util.JSONObjectUtils
import com.nimbusds.jose.util.X509CertUtils
import com.nimbusds.jwt.JWTClaimsSet
import com.nimbusds.jwt.SignedJWT
import com.nimbusds.jwt.proc.BadJWTException
import com.nimbusds.jwt.proc.DefaultJWTProcessor
import com.nimbusds.jwt.proc.JWTClaimsSetVerifier
import com.nimbusds.jwt.util.DateUtils
import eu.europa.ec.eudi.openid4vp.*
import eu.europa.ec.eudi.openid4vp.RequestValidationError.NoMatchingClientPrefixInMultiSignedRequest
import eu.europa.ec.eudi.openid4vp.SupportedClientIdPrefix.Preregistered
import eu.europa.ec.eudi.openid4vp.internal.*
import eu.europa.ec.eudi.openid4vp.internal.JwsJson.Companion.flatten
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.withContext
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import java.net.URI
import java.security.MessageDigest
import java.security.PublicKey
import java.security.cert.X509Certificate
import java.time.Clock
import java.time.Instant
import java.util.*
import kotlin.time.Duration
import kotlin.time.toKotlinDuration

internal sealed interface AuthenticatedClient {
    data class Preregistered(
        val preregisteredClient: PreregisteredClient,
    ) : AuthenticatedClient

    data class RedirectUri(
        val clientId: URI,
    ) : AuthenticatedClient

    data class DecentralizedIdentifier(
        val client: DID,
        val publicKey: PublicKey,
    ) : AuthenticatedClient

    data class VerifierAttestation(
        val clientId: OriginalClientId,
        val claims: VerifierAttestationClaims,
    ) : AuthenticatedClient

    data class X509SanDns(
        val clientId: OriginalClientId,
        val chain: List<X509Certificate>,
    ) : AuthenticatedClient

    data class X509Hash(
        val clientId: OriginalClientId,
        val chain: List<X509Certificate>,
    ) : AuthenticatedClient

    data class Origin(
        val clientId: OriginalClientId,
    ) : AuthenticatedClient
}

internal data class AuthenticatedRequest(
    val client: AuthenticatedClient,
    val requestObject: UnvalidatedRequestObject,
)

internal class RequestAuthenticator private constructor(
    private val clientAuthenticator: ClientAuthenticator,
    private val signatureVerifier: JarJwtSignatureVerifier,
) {
    suspend fun authenticateRequestOverDCApi(
        origin: String,
        request: ReceivedRequest,
    ): AuthenticatedRequest {
        val (client, signedJwt) = clientAuthenticator.authenticateClientOverDCApi(origin, request)
        return when (request) {
            is ReceivedRequest.Unsigned -> {
                AuthenticatedRequest(client, request.requestObject)
            }

            else -> {
                requireNotNull(signedJwt) {
                    "Expected a signed request but was not."
                }
                with(signatureVerifier) {
                    verifySignature(client, signedJwt)
                }
                val requestObject =
                    when (request) {
                        is ReceivedRequest.Signed -> signedJwt.requestObject()
                        is ReceivedRequest.MultiSigned -> signedJwt.requestObject().extendWithHeaderAttributes(signedJwt.header)
                        else -> error("Cannot happen")
                    }
                AuthenticatedRequest(client, requestObject)
            }
        }
    }

    suspend fun authenticateRequestOverHttp(request: ReceivedRequest): AuthenticatedRequest =
        coroutineScope {
            val client = clientAuthenticator.authenticateClientOverHttp(request)
            when (request) {
                is ReceivedRequest.Unsigned -> {
                    AuthenticatedRequest(client, request.requestObject)
                }

                is ReceivedRequest.Signed -> {
                    val signedJwt = request.jwsJson.toSignedJwt()
                    with(signatureVerifier) { verifySignature(client, signedJwt) }
                    AuthenticatedRequest(client, signedJwt.requestObject())
                }

                is ReceivedRequest.MultiSigned -> {
                    error("Multisigned requests are not expected over redirects.")
                }
            }
        }

    companion object {
        operator fun invoke(openId4VPConfig: OpenId4VPConfig) =
            RequestAuthenticator(
                clientAuthenticator = ClientAuthenticator(openId4VPConfig),
                signatureVerifier = JarJwtSignatureVerifier(openId4VPConfig),
            )
    }
}

internal class ClientAuthenticator(
    private val openId4VPConfig: OpenId4VPConfig,
) {
    /**
     * In case of DC API channel client_id is present per case:
     * - When request is unsinged is not included in request and is implied to be 'origin:<origin as passed from DC API call>'
     * - When request is a JWS in compact serialization client_id is expected to exist in claims
     * - When request is a JWS in JSON serialization client_id must exist in the header of each signature
     */
    suspend fun authenticateClientOverDCApi(
        origin: String,
        request: ReceivedRequest,
    ): Pair<AuthenticatedClient, SignedJWT?> =
        when (request) {
            is ReceivedRequest.Unsigned -> {
                AuthenticatedClient.Origin(origin) to null
            }

            is ReceivedRequest.Signed -> {
                val signedJwt = request.jwsJson.toSignedJwt()
                val (originalClientId, clientIdPrefix) = originalClientIdAndPrefix(signedJwt.requestObject())
                authenticateClientPrefix(originalClientId, clientIdPrefix, signedJwt) to signedJwt
            }

            is ReceivedRequest.MultiSigned -> {
                val policy = openId4VPConfig.signedRequestConfiguration.multiSignedRequestsPolicy
                val (originalClientId, clientIdPrefix, signedJwt) = request.jwsJson apply policy
                authenticateClientPrefix(originalClientId, clientIdPrefix, signedJwt) to signedJwt
            }
        }

    private infix fun JwsJson.General.apply(
        policy: MultiSignedRequestsPolicy,
    ): Triple<OriginalClientId, SupportedClientIdPrefix, SignedJWT> =
        when (policy) {
            is MultiSignedRequestsPolicy.Expect -> {
                matchExpectedClientPrefix(policy.clientPrefix)
            }

            MultiSignedRequestsPolicy.NotSupported -> {
                throw RequestValidationError.MultiSignedRequestsNotSupported.asException()
            }
        }

    /**
     * In case of HTTP channel client_id is mandatory to always exist.
     */
    suspend fun authenticateClientOverHttp(request: ReceivedRequest): AuthenticatedClient {
        val (signedRequest, requestObject) =
            when (request) {
                is ReceivedRequest.Unsigned -> {
                    null to request.requestObject
                }

                is ReceivedRequest.Signed -> {
                    val signedRequest = request.jwsJson.toSignedJwt()
                    signedRequest to signedRequest.requestObject()
                }

                is ReceivedRequest.MultiSigned -> {
                    error("Multisigned requests are not expected over redirects.")
                }
            }
        val (originalClientId, clientIdPrefix) = originalClientIdAndPrefix(requestObject)
        return authenticateClientPrefix(originalClientId, clientIdPrefix, signedRequest)
    }

    private fun JwsJson.General.matchExpectedClientPrefix(
        expectedPrefix: ClientIdPrefix,
    ): Triple<OriginalClientId, SupportedClientIdPrefix, SignedJWT> =
        // Every signature is matched, so that a malformed client_id is rejected regardless of its position
        flatten()
            .mapNotNull { flattened -> flattened.matchClientPrefix(expectedPrefix) }
            .firstOrNull()
            ?: throw NoMatchingClientPrefixInMultiSignedRequest.asException()

    /**
     * Matches a single signature of a multi-signed request against the [expectedPrefix].
     *
     * @return the client identification and the signed JWT of this signature, or `null` if the
     * signature carries no `client_id` or its `client_id` uses a different prefix
     */
    private fun JwsJson.Flattened.matchClientPrefix(
        expectedPrefix: ClientIdPrefix,
    ): Triple<OriginalClientId, SupportedClientIdPrefix, SignedJWT>? {
        val clientId = clientIdFromProtectedHeader() ?: return null
        val verifierId =
            VerifierId.parse(clientId).getOrElse {
                throw invalidPrefix("Invalid client_id: ${it.message}")
            }
        if (verifierId.prefix != expectedPrefix) return null

        val supportedClientIdPrefix = openId4VPConfig.supportedClientIdPrefix(verifierId.prefix)
        ensureNotNull(supportedClientIdPrefix) { RequestValidationError.UnsupportedClientIdPrefix.asException() }
        return Triple(verifierId.originalClientId, supportedClientIdPrefix, toSignedJwt())
    }

    private fun JwsJson.Flattened.clientIdFromProtectedHeader(): String? {
        val protectedHeader = protected?.decodeAs<JsonObject>()
        return protectedHeader?.get("client_id")?.let {
            ensure(it is JsonPrimitive) { error("Invalid client_id") }
            it.content
        }
    }

    private suspend fun authenticateClientPrefix(
        originalClientId: OriginalClientId,
        clientIdPrefix: SupportedClientIdPrefix,
        signedRequest: SignedJWT?,
    ): AuthenticatedClient =
        when (clientIdPrefix) {
            is Preregistered -> {
                val registeredClient = clientIdPrefix.clients[originalClientId]
                ensureNotNull(registeredClient) { RequestValidationError.InvalidClientId.asException() }
                signedRequest?.let {
                    ensureNotNull(registeredClient.jarConfig) {
                        invalidPrefix("$registeredClient cannot place signed request")
                    }
                }
                AuthenticatedClient.Preregistered(registeredClient)
            }

            SupportedClientIdPrefix.RedirectUri -> {
                ensure(signedRequest == null) {
                    invalidPrefix("${clientIdPrefix.prefix()} cannot be used in signed request")
                }
                val originalClientIdAsUri =
                    originalClientId.asHttpsURI { RequestValidationError.InvalidClientId.asException() }.getOrThrow()
                AuthenticatedClient.RedirectUri(originalClientIdAsUri)
            }

            is SupportedClientIdPrefix.X509SanDns -> {
                ensure(signedRequest != null) {
                    invalidPrefix("${clientIdPrefix.prefix()} cannot be used in unsigned request")
                }
                val chain = x5c(signedRequest, clientIdPrefix.trust)

                val alternativeNames = chain.first().sanOfDNSName().getOrNull()
                ensureNotNull(alternativeNames) { invalidJarJwt("Certificates misses DNS names") }
                ensure(originalClientId in alternativeNames) {
                    invalidJarJwt("ClientId not found in certificate's subject alternative names")
                }

                AuthenticatedClient.X509SanDns(originalClientId, chain)
            }

            is SupportedClientIdPrefix.DecentralizedIdentifier -> {
                ensure(signedRequest != null) {
                    invalidPrefix("${clientIdPrefix.prefix()} cannot be used in unsigned request")
                }
                val originalClientIdAsDID =
                    ensureNotNull(DID.parse(originalClientId).getOrNull()) {
                        RequestValidationError.InvalidClientId.asException()
                    }
                val clientPubKey = lookupKeyByDID(signedRequest, originalClientIdAsDID, clientIdPrefix.lookup)
                AuthenticatedClient.DecentralizedIdentifier(originalClientIdAsDID, clientPubKey)
            }

            is SupportedClientIdPrefix.VerifierAttestation -> {
                ensure(signedRequest != null) {
                    invalidPrefix("${clientIdPrefix.prefix()} cannot be used in unsigned request")
                }
                val attestedClaims =
                    verifierAttestation(openId4VPConfig.clock, clientIdPrefix, signedRequest, originalClientId)
                AuthenticatedClient.VerifierAttestation(originalClientId, attestedClaims)
            }

            is SupportedClientIdPrefix.X509Hash -> {
                ensure(signedRequest != null) {
                    invalidPrefix("${clientIdPrefix.prefix()} cannot be used in unsigned request")
                }
                val chain = x5c(signedRequest, clientIdPrefix.trust)

                val expectedHash =
                    base64UrlNoPadding.encode(
                        MessageDigest.getInstance("SHA-256").digest(chain.first().encoded),
                    )
                ensure(expectedHash == originalClientId) {
                    invalidJarJwt("ClientId does not match leaf certificate's SHA-256 hash")
                }

                AuthenticatedClient.X509Hash(originalClientId, chain)
            }
        }

    private fun originalClientIdAndPrefix(requestObject: UnvalidatedRequestObject): Pair<OriginalClientId, SupportedClientIdPrefix> {
        val clientId =
            ensureNotNull(requestObject.clientId) {
                RequestValidationError.MissingClientId.asException()
            }
        val verifierId =
            VerifierId.parse(clientId).getOrElse { throw invalidPrefix("Invalid client_id: ${it.message}") }
        val supportedClientIdPrefix = openId4VPConfig.supportedClientIdPrefix(verifierId.prefix)
        ensureNotNull(supportedClientIdPrefix) { RequestValidationError.UnsupportedClientIdPrefix.asException() }
        return verifierId.originalClientId to supportedClientIdPrefix
    }

    private suspend fun x5c(
        requestJwt: SignedJWT,
        trust: X509CertificateTrust,
    ): List<X509Certificate> {
        val x5c = requestJwt.header?.x509CertChain
        ensureNotNull(x5c) { invalidJarJwt("Missing x5c") }
        val pubCertChain =
            runCatchingCancellable {
                x5c.map { X509CertUtils.parseWithException(it.decode()) }
            }.getOrElse { ex ->
                throw invalidJarJwt("Invalid x5c: ${ex.message}")
            }
        ensure(pubCertChain.isNotEmpty()) { invalidJarJwt("Invalid x5c") }
        val isTrusted =
            runCatchingCancellable { trust.isTrusted(pubCertChain) }.getOrElse { ex ->
                throw untrustedVerifier(ex)
            }
        ensure(isTrusted) { untrustedVerifier(null) }
        return pubCertChain
    }
}

private suspend fun lookupKeyByDID(
    signedRequest: SignedJWT,
    clientId: DID,
    lookupPublicKeyByDIDUrl: LookupPublicKeyByDIDUrl,
): PublicKey =
    withContext(Dispatchers.IO) {
        val keyUrl: AbsoluteDIDUrl =
            run {
                val kid =
                    ensureNotNull(signedRequest.header?.keyID) {
                        invalidJarJwt("Missing kid for client_id $clientId")
                    }
                ensureNotNull(AbsoluteDIDUrl.parse(kid).getOrNull()) {
                    invalidJarJwt("kid should be DID URL")
                }
            }
        val keyDid = keyUrl.didPart()
        ensure(keyDid == clientId) {
            invalidJarJwt("kid should be DID URL sub-resource of $clientId but is $keyUrl")
        }
        val key = runCatchingCancellable { lookupPublicKeyByDIDUrl.resolveKey(keyUrl.uri) }.getOrNull()
        ensureNotNull(key) {
            RequestValidationError.DIDResolutionFailed(keyUrl.toString()).asException()
        }
    }

private fun verifierAttestation(
    clock: Clock,
    supportedPrefix: SupportedClientIdPrefix.VerifierAttestation,
    signedRequest: SignedJWT,
    originalClientId: OriginalClientId,
): VerifierAttestationClaims {
    val (trust, skew) = supportedPrefix

    fun invalidVerifierAttestationJwt(cause: String?) = invalidJarJwt("Invalid VerifierAttestation JWT. Details: $cause")

    val verifierAttestationJwt =
        run {
            val jwtString = signedRequest.header.customParams["jwt"]
            ensureNotNull(jwtString) { invalidJarJwt("Missing jwt JOSE Header") }
            ensure(jwtString is String) { invalidJarJwt("jwt JOSE Header doesn't contain a JWT") }

            val parsedJwt =
                runCatchingCancellable { SignedJWT.parse(jwtString) }.getOrElse { error ->
                    throw invalidVerifierAttestationJwt("Cannot be parsed  $error")
                }
            val expectedType = "verifier-attestation+jwt"
            ensure(parsedJwt.header.type == JOSEObjectType(expectedType)) {
                invalidVerifierAttestationJwt("typ is not $expectedType ")
            }
            parsedJwt.apply {
                val isTrusted =
                    runCatchingCancellable { verify(trust) }
                        .getOrElse { throw untrustedVerifier(it) }
                ensure(isTrusted) { untrustedVerifier(null) }
            }
        }

    val verifierAttestationClaimSet =
        try {
            TimeChecks(clock, skew.toKotlinDuration()).verify(verifierAttestationJwt.jwtClaimsSet, null)
            verifierAttestationJwt.verifierAttestationClaims()
        } catch (t: Throwable) {
            throw invalidVerifierAttestationJwt(t.message)
        }
    ensure(verifierAttestationClaimSet.sub == originalClientId) {
        invalidVerifierAttestationJwt("sub claim and authorization's request client_id don't match")
    }

    return verifierAttestationClaimSet
}

/**
 * Validates a JWT that represents an Authorization Request according to RFC9101
 *
 * @param openId4VPConfig wallet's configuration
 */
private class JarJwtSignatureVerifier(
    private val openId4VPConfig: OpenId4VPConfig,
) {
    @Throws(AuthorizationRequestException::class)
    fun verifySignature(
        client: AuthenticatedClient,
        signedJwt: SignedJWT,
    ) {
        try {
            val jwtProcessor =
                DefaultJWTProcessor<SecurityContext>().apply {
                    jwsTypeVerifier = DefaultJOSEObjectTypeVerifier(JOSEObjectType(OpenId4VPSpec.AUTHORIZATION_REQUEST_OBJECT_TYPE))
                    jwsKeySelector = jwsKeySelector(client)
                    jwtClaimsSetVerifier =
                        TimeChecks(openId4VPConfig.clock, openId4VPConfig.signedRequestConfiguration.clockSkew.toKotlinDuration())
                }
            jwtProcessor.process(signedJwt, null)
        } catch (e: JOSEException) {
            throw RuntimeException(e)
        } catch (e: BadJOSEException) {
            throw invalidJarJwt("Invalid signature ${e.message}")
        }
    }

    @Throws(AuthorizationRequestException::class)
    private fun jwsKeySelector(client: AuthenticatedClient): JWSKeySelector<SecurityContext> =
        when (client) {
            is AuthenticatedClient.Preregistered -> {
                getPreRegisteredClientJwsSelector(client)
            }

            is AuthenticatedClient.RedirectUri -> {
                throw RequestValidationError.UnsupportedClientIdPrefix.asException()
            }

            is AuthenticatedClient.DecentralizedIdentifier -> {
                JWSKeySelector<SecurityContext> { _, _ -> listOf(client.publicKey) }
            }

            is AuthenticatedClient.VerifierAttestation -> {
                JWSKeySelector<SecurityContext> { _, _ -> listOf(client.claims.verifierPubJwk.toPublicKey()) }
            }

            is AuthenticatedClient.X509SanDns -> {
                JWSKeySelector<SecurityContext> { _, _ -> listOf(client.chain[0].publicKey) }
            }

            is AuthenticatedClient.X509Hash -> {
                JWSKeySelector<SecurityContext> { _, _ -> listOf(client.chain[0].publicKey) }
            }

            is AuthenticatedClient.Origin -> {
                throw RequestValidationError.UnsupportedClientIdPrefix.asException()
            }
        }

    @Throws(AuthorizationRequestException::class)
    private fun getPreRegisteredClientJwsSelector(
        preregistered: AuthenticatedClient.Preregistered,
    ): JWSVerificationKeySelector<SecurityContext> {
        val trustedClient = preregistered.preregisteredClient
        val jarConfig = checkNotNull(trustedClient.jarConfig)

        val (jarSigningAlg, jwkSet) = jarConfig

        return JWSVerificationKeySelector(jarSigningAlg, ImmutableJWKSet(jwkSet))
    }
}

private val gson: Gson = Gson()

private fun invalidPrefix(cause: String): AuthorizationRequestException = RequestValidationError.InvalidClientIdPrefix(cause).asException()

private fun invalidJarJwt(cause: String): AuthorizationRequestException = RequestValidationError.InvalidJarJwt(cause).asException()

private fun untrustedVerifier(cause: Throwable?): AuthorizationRequestException =
    RequestValidationError.UntrustedVerifier(cause).asException()

internal fun SignedJWT.requestObject(): UnvalidatedRequestObject =
    jsonSupport.decodeFromString(JSONObjectUtils.toJSONString(jwtClaimsSet.toJSONObject()))

private fun UnvalidatedRequestObject.extendWithHeaderAttributes(header: JWSHeader?): UnvalidatedRequestObject =
    header
        ?.getCustomParam(OpenId4VPSpec.VERIFIER_INFO)
        ?.let { verifierInfo ->
            val verifierInfoTO =
                runCatchingCancellable {
                    jsonSupport.decodeFromString<VerifierInfoTO>(gson.toJson(verifierInfo))
                }.getOrElse { error ->
                    throw RequestValidationError
                        .InvalidVerifierInfo("Invalid ${OpenId4VPSpec.VERIFIER_INFO} in JWS header. Cause: ${error.message}")
                        .asException()
                }
            this.copy(verifierInfo = verifierInfoTO)
        } ?: this

internal data class VerifierAttestationClaims(
    val iss: String,
    val sub: String,
    val iat: Instant?,
    val exp: Instant,
    val nbf: Instant?,
    val verifierPubJwk: AsymmetricJWK,
    val redirectUris: List<String>?,
    val responseUris: List<String>?,
)

private fun SignedJWT.verifierAttestationClaims(): VerifierAttestationClaims =
    with(jwtClaimsSet) {
        VerifierAttestationClaims(
            iss = requireNotNull(issuer) { "Missing iss" },
            sub = requireNotNull(subject) { "Missing sub" },
            iat = issueTime?.toInstant(),
            exp = requireNotNull(expirationTime?.toInstant()) { "Missing exp" },
            nbf = notBeforeTime?.toInstant(),
            verifierPubJwk =
                run {
                    val cnf = requireNotNull(getJSONObjectClaim("cnf")) { "Missing cnf" }
                    val jwk =
                        runCatchingCancellable {
                            val jwkObj = requireNotNull(cnf["jwk"]) { "Missing jwk" }
                            JWK.parse(gson.toJson(jwkObj))
                        }.getOrNull()
                    requireNotNull(jwk) { "Missing jwk" }
                    require(!jwk.isPrivate) { "Not a public JWK" }
                    require(jwk is AsymmetricJWK) { "Not a valid JWK" }
                    jwk
                },
            redirectUris = getStringListClaim("redirect_uris")?.toList(),
            responseUris = getStringListClaim("response_uris")?.toList(),
        )
    }

private class TimeChecks(
    private val clock: Clock,
    private val skew: Duration,
) : JWTClaimsSetVerifier<SecurityContext> {
    @Throws(BadJWTException::class)
    override fun verify(
        claimsSet: JWTClaimsSet,
        context: SecurityContext?,
    ) {
        val now = Date.from(clock.instant())
        val skewInSeconds = skew.inWholeSeconds

        val exp = claimsSet.expirationTime
        if (exp != null && !DateUtils.isAfter(exp, now, skewInSeconds)) {
            throw BadJWTException("Expired JWT")
        }

        val nbf = claimsSet.notBeforeTime
        if (nbf != null && !DateUtils.isBefore(nbf, now, skewInSeconds)) {
            throw BadJWTException("JWT before use time")
        }
    }
}
