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
package eu.europa.ec.eudi.openid4vp.internal.response

import com.nimbusds.jose.EncryptionMethod
import com.nimbusds.jose.JWEAlgorithm
import com.nimbusds.jose.crypto.ECDHDecrypter
import com.nimbusds.jose.jwk.Curve
import com.nimbusds.jose.jwk.ECKey
import com.nimbusds.jose.jwk.JWKSet
import com.nimbusds.jose.jwk.KeyUse
import com.nimbusds.jose.jwk.gen.ECKeyGenerator
import com.nimbusds.jose.util.Base64URL
import com.nimbusds.jwt.EncryptedJWT
import com.nimbusds.jwt.JWTClaimsSet
import eu.europa.ec.eudi.openid4vp.*
import eu.europa.ec.eudi.openid4vp.RequestValidationError.MissingNonce
import eu.europa.ec.eudi.openid4vp.dcql.*
import eu.europa.ec.eudi.openid4vp.dcql.ClaimPathElement.Claim
import eu.europa.ec.eudi.openid4vp.internal.request.ClientMetaDataValidator
import eu.europa.ec.eudi.openid4vp.internal.request.UnvalidatedClientMetaData
import eu.europa.ec.eudi.openid4vp.internal.request.ValidatedClientMetaData
import eu.europa.ec.eudi.openid4vp.internal.request.asHttpsURL
import eu.europa.ec.eudi.openid4vp.internal.response.DefaultDispatcherTest.Verifier.assertIsJwtEncryptedWithVerifiersPublicKey
import io.ktor.client.*
import io.ktor.client.engine.mock.*
import io.ktor.client.plugins.contentnegotiation.*
import io.ktor.client.request.forms.*
import io.ktor.http.*
import io.ktor.serialization.kotlinx.json.*
import io.ktor.util.*
import kotlinx.coroutines.test.runTest
import kotlinx.serialization.json.*
import org.junit.jupiter.api.DisplayName
import org.junit.jupiter.api.Nested
import org.junit.jupiter.api.assertDoesNotThrow
import org.junit.jupiter.api.assertThrows
import java.net.URI
import java.time.Clock
import kotlin.test.*

@DisplayName("When dispatching OpenId4VP responses")
class DefaultDispatcherTest {
    //
    // Verifier settings
    //

    internal object Verifier {
        val CLIENT_ORIGINAL_ID = "https://client.example.org"

        val CLIENT = Client.Preregistered(CLIENT_ORIGINAL_ID, "Verifier")

        val responseEncryptionKeyPair: ECKey =
            ECKeyGenerator(Curve.P_256)
                .keyUse(KeyUse.ENCRYPTION)
                .algorithm(JWEAlgorithm.ECDH_ES)
                .keyID("123")
                .generate()

        val metaDataRequestingEncryptedResponse =
            UnvalidatedClientMetaData(
                jwks = JWKSet(responseEncryptionKeyPair).toJsonObject(true),
                responseEncryptionMethodsSupported = listOf(EncryptionMethod.A256GCM.name),
                vpFormatsSupported =
                    VpFormatsSupported(
                        sdJwtVc = VpFormatsSupported.SdJwtVc.HAIP,
                        msoMdoc =
                            VpFormatsSupported.MsoMdoc(
                                issuerAuthAlgorithms = listOf(CoseAlgorithm(-7)),
                                deviceAuthAlgorithms = listOf(CoseAlgorithm(-7)),
                            ),
                    ),
            )

        private fun JWKSet.toJsonObject(publicKeysOnly: Boolean = true): JsonObject =
            Json.parseToJsonElement(this.toString(publicKeysOnly)).jsonObject

        fun String.assertIsJwtEncryptedWithVerifiersPublicKey(): EncryptedJWT {
            val jwt = assertDoesNotThrow { EncryptedJWT.parse(this) }
            val rsaDecrypter = ECDHDecrypter(responseEncryptionKeyPair)
            jwt.decrypt(rsaDecrypter)
            return jwt
        }

        fun createOpenId4VPRequest(
            unvalidatedClientMetaData: UnvalidatedClientMetaData,
            responseMode: ResponseMode,
            state: String? = null,
        ): ResolvedRequestObject {
            val query =
                DCQL(
                    credentials =
                        Credentials(
                            CredentialQuery.sdJwtVc(
                                id = QueryId("query_for_identity"),
                                DCQLMetaSdJwtVcExtensions(listOf("identity_credential")),
                            ),
                        ),
                )
            val clientMetadataValidated =
                ClientMetaDataValidator.validateClientMetaData(
                    unvalidatedClientMetaData,
                    responseMode,
                    query,
                    Wallet.config.responseEncryptionConfiguration,
                    Wallet.config.vpFormatsSupported,
                )

            return ResolvedRequestObject(
                query = query,
                responseEncryptionSpecification = clientMetadataValidated.responseEncryptionSpecification,
                vpFormatsSupported =
                    VpFormatsSupported(
                        msoMdoc =
                            VpFormatsSupported.MsoMdoc(
                                issuerAuthAlgorithms = listOf(CoseAlgorithm(-7)),
                                deviceAuthAlgorithms = listOf(CoseAlgorithm(-7)),
                            ),
                    ),
                client = CLIENT,
                nonce = "0S6_WzA2Mj",
                responseMode = responseMode,
                state = state ?: genState(),
                transactionData = null,
                verifierInfo = null,
            )
        }
    }

    //
    // Wallet settings
    //

    private object Wallet {
        val config =
            OpenId4VPConfig(
                supportedClientIdPrefixes = listOf(SupportedClientIdPrefix.X509SanDns.NoValidation),
                responseEncryptionConfiguration =
                    ResponseEncryptionConfiguration.Supported(
                        supportedAlgorithms = listOf(Verifier.responseEncryptionKeyPair.algorithm as JWEAlgorithm),
                        supportedMethods = listOf(EncryptionMethod.A256GCM),
                    ),
                vpFormatsSupported =
                    VpFormatsSupported(
                        VpFormatsSupported.SdJwtVc.HAIP,
                        VpFormatsSupported.MsoMdoc(
                            issuerAuthAlgorithms = listOf(CoseAlgorithm(-7)),
                            deviceAuthAlgorithms = listOf(CoseAlgorithm(-7)),
                        ),
                    ),
                clock = Clock.systemDefaultZone(),
            )

        /**
         * Creates a [DispatcherOverHttp] that mocks the behavior of a Verifier, in case of posting
         * an authorization response (direct post, or direct post jwt response_mode).
         *
         * The verifier asserts that it receives an HTTP Post, which contains [FormDataContent], having
         * a parameter named `response`
         *
         * @param responseBodyRedirectUri redirect uri to be included in the generate response body
         * @param responseParameterAssertions assertions applicable to the content of the form parameter
         * `response`
         */
        fun createDispatcherWithVerifierAsserting(
            responseBodyRedirectUri: URI? = null,
            responseParameterAssertions: (String) -> Unit,
        ): DispatcherOverHttp {
            val mockEngine =
                MockEngine { request ->
                    assertEquals(HttpMethod.Post, request.method)
                    request.body.contentType?.let {
                        assertEquals("application/x-www-form-urlencoded", it.toString())
                    }
                    request.headers[HttpHeaders.ContentType]?.let {
                        assertEquals("application/x-www-form-urlencoded", it)
                    }
                    val body = assertIs<FormData>(request.body)
                    val responseParameter = body.formData["response"] as String
                    responseParameterAssertions(responseParameter)

                    val response =
                        buildJsonObject {
                            responseBodyRedirectUri?.let { put("redirect_uri", JsonPrimitive(it.toString())) }
                        }.toString()

                    respond(
                        response,
                        HttpStatusCode.OK,
                        headers { append(HttpHeaders.ContentType, ContentType.Application.Json) },
                    )
                }

            val httpClient =
                createHttpClient(mockEngine).config {
                    expectSuccess = true
                    install(ContentNegotiation) {
                        json()
                    }
                }

            return DefaultDispatcherOverHttp(httpClient)
        }
    }

    @Nested
    @DisplayName("... as an ecrypted direct post (direct_post.jwt)")
    inner class DirectPostJwtResponse {
        @Test
        fun `client metadata does not match with wallet's supported algorithms`(): Unit =
            runTest {
                val responseMode = ResponseMode.QueryJwt(URI.create("foo://bar"))

                val exception =
                    assertThrows<AuthorizationRequestException> {
                        ClientMetaDataValidator.validateClientMetaData(
                            Verifier.metaDataRequestingEncryptedResponse,
                            responseMode,
                            null,
                            ResponseEncryptionConfiguration.NotSupported,
                            VpFormatsSupported(VpFormatsSupported.SdJwtVc.HAIP),
                        )
                    }

                assertIs<RequestValidationError.UnsupportedClientMetaData>(exception.error)
            }

        @Test
        fun `if response type direct_post jwt, JWE should be returned if only encryption info specified`() =
            runTest {
                val verifierRequest =
                    Verifier.createOpenId4VPRequest(
                        Verifier.metaDataRequestingEncryptedResponse,
                        ResponseMode.DirectPostJwt("https://respond.here".asHttpsURL().getOrThrow()),
                    )

                suspend fun test(
                    verifiablePresentations: List<VerifiablePresentation>,
                    redirectUri: URI? = null,
                ) {
                    val vpTokenConsensus =
                        Consensus.PositiveConsensus(
                            VerifiablePresentations(
                                mapOf(
                                    QueryId("psId") to verifiablePresentations,
                                ),
                            ),
                        )

                    val dispatcher =
                        Wallet.createDispatcherWithVerifierAsserting(redirectUri) { responseParam ->
                            val encryptedJwt = responseParam.assertIsJwtEncryptedWithVerifiersPublicKey()
                            assertEquals(Base64URL.encode(verifierRequest.nonce), encryptedJwt.header.agreementPartyVInfo)
                            assertEquals(Base64URL.encode("dummy_apu"), encryptedJwt.header.agreementPartyUInfo)

                            val jwtClaimSet = encryptedJwt.jwtClaimsSet
                            val vpTokenClaim = jwtClaimSet.vpTokenClaim()
                            assertEquals(vpTokenConsensus.verifiablePresentations.asJsonObject(), vpTokenClaim)
                        }

                    val outcome =
                        dispatcher.dispatch(
                            verifierRequest,
                            vpTokenConsensus,
                            EncryptionParameters.DiffieHellman(Base64URL.encode("dummy_apu")),
                        )
                    val expectedOutcome = DispatchOutcome.VerifierResponse.Accepted(redirectUri)
                    assertEquals(expectedOutcome, outcome)
                }

                test(
                    listOf(VerifiablePresentation.Generic("dummy_vp_token")),
                    redirectUri = null,
                )
                test(
                    listOf(VerifiablePresentation.Generic("dummy_vp_token")),
                    redirectUri = URI.create("https://redirect.here"),
                )
            }

        @Test
        fun `if response direct_post jwt with encryption required, negative consensus must be dispatched in response`() =
            runTest {
                val verifierRequest =
                    Verifier.createOpenId4VPRequest(
                        Verifier.metaDataRequestingEncryptedResponse,
                        ResponseMode.DirectPostJwt("https://respond.here".asHttpsURL().getOrThrow()),
                    )

                val negativeConsensus = Consensus.NegativeConsensus

                val dispatcher =
                    Wallet.createDispatcherWithVerifierAsserting { responseParam ->
                        val encryptedJwt = responseParam.assertIsJwtEncryptedWithVerifiersPublicKey()
                        assertEquals(Base64URL.encode(verifierRequest.nonce), encryptedJwt.header.agreementPartyVInfo)
                        assertEquals(Base64URL.encode("dummy_apu"), encryptedJwt.header.agreementPartyUInfo)

                        val jwtClaimSet = encryptedJwt.jwtClaimsSet
                        val errorClam = jwtClaimSet.getStringClaim("error")
                        assertNotNull(errorClam)
                        assertEquals("access_denied", errorClam)
                    }

                dispatcher.dispatch(
                    verifierRequest,
                    negativeConsensus,
                    EncryptionParameters.DiffieHellman(Base64URL.encode("dummy_apu")),
                )
            }

        @Test
        fun `support vp_token with multiple verifiable presentations`() =
            runTest {
                suspend fun test(
                    verifiablePresentations: VerifiablePresentations,
                    redirectUri: URI? = null,
                ) {
                    val responseMode = ResponseMode.DirectPostJwt("https://respond.here".asHttpsURL().getOrThrow())
                    val resolvedRequest =
                        Verifier.createOpenId4VPRequest(Verifier.metaDataRequestingEncryptedResponse, responseMode)
                    val vpTokenConsensus =
                        Consensus.PositiveConsensus(
                            verifiablePresentations = verifiablePresentations,
                        )

                    val dispatcher =
                        Wallet.createDispatcherWithVerifierAsserting(redirectUri) { responseParam ->
                            val jwtClaimsSet = responseParam.assertIsJwtEncryptedWithVerifiersPublicKey().jwtClaimsSet
                            assertEquals(
                                vpTokenConsensus.verifiablePresentations.asJsonObject(),
                                jwtClaimsSet.vpTokenClaim(),
                            )
                        }

                    val expectedOutcome = DispatchOutcome.VerifierResponse.Accepted(redirectUri)
                    val outcome =
                        dispatcher.dispatch(
                            resolvedRequest,
                            vpTokenConsensus,
                            EncryptionParameters.DiffieHellman(Base64URL.encode("dummy_apu")),
                        )
                    assertEquals(expectedOutcome, outcome)
                }

                test(vpTokenWithMultipleGenericPresentations())
                test(vpTokenWithMultipleGenericPresentations(), URI.create("https://redirect.here"))
                test(vpTokenWithMultipleMixedPresentations(), URI.create("https://redirect.here"))
            }

        @Test
        fun `support dcql vp_token`() =
            runTest {
                suspend fun test(
                    resolvedRequest: ResolvedRequestObject,
                    consensus: Consensus,
                    redirectUri: URI? = null,
                ) {
                    val dispatcher =
                        Wallet.createDispatcherWithVerifierAsserting(redirectUri) { responseParam ->
                            val jwtClaimsSet = responseParam.assertIsJwtEncryptedWithVerifiersPublicKey().jwtClaimsSet
                            when (consensus) {
                                is Consensus.PositiveConsensus -> {
                                    assertEquals(
                                        consensus.verifiablePresentations.asJsonObject(),
                                        jwtClaimsSet.vpTokenClaim(),
                                    )
                                }

                                else -> {
                                    fail("Expected positive consensus")
                                }
                            }
                        }

                    val expectedOutcome = DispatchOutcome.VerifierResponse.Accepted(redirectUri)
                    val outcome =
                        dispatcher.dispatch(
                            resolvedRequest,
                            consensus,
                            EncryptionParameters.DiffieHellman(Base64URL.encode("dummy_apu")),
                        )
                    assertEquals(expectedOutcome, outcome)
                }

                val responseMode = ResponseMode.DirectPostJwt("https://respond.here".asHttpsURL().getOrThrow())
                test(
                    createOpenID4VPRequestWithDCQL(Verifier.metaDataRequestingEncryptedResponse, responseMode),
                    Consensus.PositiveConsensus(dcqlVpTokenWithGenericPresentation()),
                )
            }

        @Test
        fun `verifier rejection with redirect_uri is reported as Rejected carrying the redirect_uri`() =
            runTest {
                val verifierRequest =
                    Verifier.createOpenId4VPRequest(
                        Verifier.metaDataRequestingEncryptedResponse,
                        ResponseMode.DirectPostJwt("https://respond.here".asHttpsURL().getOrThrow()),
                    )
                val redirectUri = URI.create("https://redirect.here")

                val mockEngine =
                    MockEngine { request ->
                        assertEquals(HttpMethod.Post, request.method)
                        val body = assertIs<FormData>(request.body)
                        assertNotNull(body.formData["response"])
                        respond(
                            buildJsonObject { put("redirect_uri", JsonPrimitive(redirectUri.toString())) }.toString(),
                            HttpStatusCode.BadRequest,
                            headers { append(HttpHeaders.ContentType, ContentType.Application.Json) },
                        )
                    }
                val httpClient =
                    createHttpClient(mockEngine).config {
                        expectSuccess = true
                        install(ContentNegotiation) { json() }
                    }
                val dispatcher = DefaultDispatcherOverHttp(httpClient)

                val outcome =
                    dispatcher.dispatch(
                        verifierRequest,
                        Consensus.NegativeConsensus,
                        EncryptionParameters.DiffieHellman(Base64URL.encode("dummy_apu")),
                    )
                val rejected = assertIs<DispatchOutcome.VerifierResponse.Rejected>(outcome)
                assertEquals(redirectUri, rejected.redirectURI)
            }

        @Test
        fun `verifier rejection without redirect_uri is reported as Rejected with null redirect_uri`() =
            runTest {
                val verifierRequest =
                    Verifier.createOpenId4VPRequest(
                        Verifier.metaDataRequestingEncryptedResponse,
                        ResponseMode.DirectPostJwt("https://respond.here".asHttpsURL().getOrThrow()),
                    )

                val mockEngine =
                    MockEngine { request ->
                        assertEquals(HttpMethod.Post, request.method)
                        val body = assertIs<FormData>(request.body)
                        assertNotNull(body.formData["response"])
                        respond(
                            "",
                            HttpStatusCode.BadRequest,
                            headers { append(HttpHeaders.ContentType, ContentType.Application.Json) },
                        )
                    }
                val httpClient =
                    createHttpClient(mockEngine).config {
                        expectSuccess = true
                        install(ContentNegotiation) { json() }
                    }
                val dispatcher = DefaultDispatcherOverHttp(httpClient)

                val outcome =
                    dispatcher.dispatch(
                        verifierRequest,
                        Consensus.NegativeConsensus,
                        EncryptionParameters.DiffieHellman(Base64URL.encode("dummy_apu")),
                    )
                val rejected = assertIs<DispatchOutcome.VerifierResponse.Rejected>(outcome)
                assertNull(rejected.redirectURI)
            }

        private suspend fun dispatchNegativeConsensusAgainstVerifierReplying(
            status: HttpStatusCode,
            body: String,
            contentType: ContentType,
        ): DispatchOutcome {
            val verifierRequest =
                Verifier.createOpenId4VPRequest(
                    Verifier.metaDataRequestingEncryptedResponse,
                    ResponseMode.DirectPostJwt("https://respond.here".asHttpsURL().getOrThrow()),
                )
            val mockEngine =
                MockEngine {
                    respond(body, status, headers { append(HttpHeaders.ContentType, contentType.toString()) })
                }
            val httpClient = createHttpClient(mockEngine).config { install(ContentNegotiation) { json() } }
            return DefaultDispatcherOverHttp(httpClient).dispatch(
                verifierRequest,
                Consensus.NegativeConsensus,
                EncryptionParameters.DiffieHellman(Base64URL.encode("dummy_apu")),
            )
        }

        @Test
        fun `verifier rejection with a non JSON body is reported as Rejected with null redirect_uri`() =
            runTest {
                val proxyErrorPage = "<html><head><title>502 Bad Gateway</title></head><body><h1>502 Bad Gateway</h1></body></html>"
                listOf(
                    Triple(HttpStatusCode.BadGateway, proxyErrorPage, ContentType.Text.Html),
                    Triple(HttpStatusCode.BadRequest, "Bad Request", ContentType.Text.Plain),
                    Triple(HttpStatusCode.BadRequest, """{"redirect_uri": "https://verifier.example/cb"}""", ContentType.Text.Plain),
                ).forEach { (status, body, contentType) ->
                    val outcome = dispatchNegativeConsensusAgainstVerifierReplying(status, body, contentType)
                    val rejected = assertIs<DispatchOutcome.VerifierResponse.Rejected>(outcome, "$status $contentType")
                    assertNull(rejected.redirectURI)
                }
            }

        @Test
        fun `verifier rejection with a JSON body carrying an invalid redirect_uri fails`() =
            runTest {
                assertFailsWith<IllegalArgumentException> {
                    dispatchNegativeConsensusAgainstVerifierReplying(
                        HttpStatusCode.BadRequest,
                        """{"redirect_uri": 42}""",
                        ContentType.Application.Json,
                    )
                }
            }

        @Test
        fun `verifier acceptance with a non JSON body is reported as Accepted with null redirect_uri`() =
            runTest {
                val outcome = dispatchNegativeConsensusAgainstVerifierReplying(HttpStatusCode.OK, "OK", ContentType.Text.Plain)
                val accepted = assertIs<DispatchOutcome.VerifierResponse.Accepted>(outcome)
                assertNull(accepted.redirectURI)
            }

        @Test
        fun `verifier acceptance with a JSON body whose Content-Type has parameters keeps the redirect_uri`() =
            runTest {
                val outcome =
                    dispatchNegativeConsensusAgainstVerifierReplying(
                        HttpStatusCode.OK,
                        """{"redirect_uri": "https://verifier.example/cb"}""",
                        ContentType.Application.Json.withCharset(Charsets.UTF_8),
                    )
                val accepted = assertIs<DispatchOutcome.VerifierResponse.Accepted>(outcome)
                assertEquals(URI.create("https://verifier.example/cb"), accepted.redirectURI)
            }

        @Test
        fun `verifier response with a JSON Content-Type but a body that is not a JSON object fails`() =
            runTest {
                assertFailsWith<IllegalArgumentException> {
                    dispatchNegativeConsensusAgainstVerifierReplying(
                        HttpStatusCode.BadRequest,
                        """["not", "an", "object"]""",
                        ContentType.Application.Json,
                    )
                }
            }

        @Test
        fun `unencrypted errors are sent when using direct_post_jwt`() =
            runTest {
                val responseMode = ResponseMode.DirectPostJwt("https://respond.here".asHttpsURL().getOrThrow())
                val error = ResolutionError.UnknownScope(Scope.OpenId)
                val state = genState()
                val errorDispatchDetails =
                    ErrorDispatchDetails(
                        responseMode,
                        "nonce",
                        state,
                        VerifierId.parse("pre-registered").getOrThrow(),
                        responseEncryptionSpecification = null,
                    )

                val errorDispatcher: ErrorDispatcher =
                    run {
                        val mockEngine =
                            MockEngine { request ->
                                val body = assertIs<FormData>(request.body)
                                assertNull(body.formData["response"])
                                assertEquals("invalid_scope", body.formData["error"])
                                assertEquals("UnknownScope(scope=Scope(value=openid))", body.formData["error_description"])
                                assertEquals(state, body.formData["state"])
                                val responseBody = buildJsonObject { }
                                respond(
                                    content = Json.encodeToString(responseBody),
                                    status = HttpStatusCode.OK,
                                    headers =
                                        headers {
                                            set(HttpHeaders.ContentType, "application/json")
                                        },
                                )
                            }
                        val httpClient =
                            HttpClient(mockEngine) {
                                install(ContentNegotiation) { json() }
                            }
                        DefaultDispatcherOverHttp(httpClient)
                    }

                val dispatchOutcome =
                    errorDispatcher.dispatchError(
                        error,
                        errorDispatchDetails,
                        encryptionParameters = EncryptionParameters.DiffieHellman(Base64URL.encode("dummy_apu")),
                    )
                assertIs<DispatchOutcome.VerifierResponse.Accepted>(dispatchOutcome)
                assertNull(dispatchOutcome.redirectURI)
            }

        private fun vpTokenWithMultipleMixedPresentations(): VerifiablePresentations =
            VerifiablePresentations(
                mapOf(
                    QueryId("psId") to
                        listOf(
                            VerifiablePresentation.Generic("dummy_vp_token"),
                            VerifiablePresentation.JsonObj(
                                buildJsonObject {
                                    put("claimString", JsonPrimitive("claim1_value"))
                                    put(
                                        "claimArray",
                                        buildJsonArray {
                                            add(JsonPrimitive("array_value_1"))
                                            add(JsonPrimitive("array_value_2"))
                                            add(JsonPrimitive("array_value_3"))
                                        },
                                    )
                                    put(
                                        "claimObject",
                                        buildJsonObject {
                                            put("child_json_obj_1", JsonPrimitive("val1"))
                                            put("child_json_obj_2", JsonPrimitive("val2"))
                                        },
                                    )
                                },
                            ),
                        ),
                ),
            )

        private fun vpTokenWithMultipleGenericPresentations(): VerifiablePresentations =
            VerifiablePresentations(
                mapOf(
                    QueryId("psId") to
                        listOf(
                            VerifiablePresentation.Generic("dummy_vp_token_1"),
                            VerifiablePresentation.Generic("dummy_vp_token_2"),
                            VerifiablePresentation.Generic("dummy_vp_token_3"),
                        ),
                ),
            )

        private fun createOpenID4VPRequestWithDCQL(
            unvalidatedClientMetaData: UnvalidatedClientMetaData,
            responseMode: ResponseMode.DirectPostJwt,
        ): ResolvedRequestObject {
            val query =
                DCQL(
                    credentials =
                        Credentials(
                            testCredentialQuery(),
                        ),
                )
            val clientMetadataValidated =
                ClientMetaDataValidator.validateClientMetaData(
                    unvalidatedClientMetaData,
                    responseMode,
                    query,
                    Wallet.config.responseEncryptionConfiguration,
                    Wallet.config.vpFormatsSupported,
                )

            return ResolvedRequestObject(
                query = query,
                responseEncryptionSpecification = clientMetadataValidated.responseEncryptionSpecification,
                vpFormatsSupported =
                    VpFormatsSupported(
                        msoMdoc =
                            VpFormatsSupported.MsoMdoc(
                                issuerAuthAlgorithms = listOf(CoseAlgorithm(-7)),
                                deviceAuthAlgorithms = listOf(CoseAlgorithm(-7)),
                            ),
                    ),
                client = Verifier.CLIENT,
                nonce = "0S6_WzA2Mj",
                responseMode = responseMode,
                state = genState(),
                transactionData = null,
                verifierInfo = null,
            )
        }

        private fun dcqlVpTokenWithGenericPresentation(): VerifiablePresentations =
            VerifiablePresentations(
                mapOf(
                    QueryId("my_credential") to listOf(VerifiablePresentation.Generic("dummy_vp_token")),
                ),
            )
    }

    @Nested
    @DisplayName("... as url query param")
    inner class QueryResponse {
        private val redirectUriBase = URI("https://foo.bar")

        @Test
        fun `when no consensus, redirect_uri must contain an error query parameter`() {
            fun test(
                state: String? = null,
                asserter: URI.(URI.() -> Unit) -> Unit,
            ) {
                val data =
                    AuthorizationResponsePayload.NoConsensusResponseData(
                        generateNonce(),
                        state,
                        VerifierId(ClientIdPrefix.PreRegistered, "client_id"),
                    )
                val response = AuthorizationResponse.Query(redirectUri = redirectUriBase, data = data)
                response
                    .encodeRedirectURI()
                    .asserter {
                        assertEquals(AuthorizationRequestErrorCode.ACCESS_DENIED.code, getQueryParameter("error"))
                    }
            }

            genState().let { state -> test(state) { assertQueryURIContainsStateAnd(state, it) } }
            test { assertQueryURIDoesNotContainStateAnd(it) }
        }

        @Test
        fun `when invalid request, redirect_uri must contain an error query parameter`() {
            fun test(
                state: String? = null,
                asserter: URI.(URI.() -> Unit) -> Unit,
            ) {
                val data =
                    AuthorizationResponsePayload.InvalidRequest(
                        MissingNonce,
                        generateNonce(),
                        state,
                        VerifierId(ClientIdPrefix.PreRegistered, "client_id"),
                    )
                val response = AuthorizationResponse.Query(redirectUriBase, data)
                val redirectURI = response.encodeRedirectURI()

                redirectURI.asserter {
                    val expectedErrorCode = AuthorizationRequestErrorCode.fromError(data.error)
                    assertEquals(expectedErrorCode.code, getQueryParameter("error"))
                }
            }

            genState().let { state -> test(state) { assertQueryURIContainsStateAnd(state, it) } }
            test { assertQueryURIDoesNotContainStateAnd(it) }
        }

        @Test
        fun `when query_jwt with encryption and negative consensus, redirect_uri must contain error ACCESS_DENIED in response`() =
            runTest {
                suspend fun test(
                    state: String? = null,
                    asserter: URI.(URI.() -> Unit) -> Unit,
                ) {
                    val verifierRequest =
                        Verifier.createOpenId4VPRequest(
                            Verifier.metaDataRequestingEncryptedResponse,
                            ResponseMode.QueryJwt("https://respond.here".asHttpsURL().getOrThrow().toURI()),
                            state,
                        )

                    val outcome =
                        HttpClient().use { httpClient ->
                            val dispatcher = DefaultDispatcherOverHttp(httpClient)
                            dispatcher.dispatch(
                                verifierRequest,
                                Consensus.NegativeConsensus,
                                EncryptionParameters.DiffieHellman(Base64URL.encode("dummy_apu")),
                            )
                        }

                    assertIs<DispatchOutcome.RedirectURI>(outcome)

                    outcome.value.asserter {
                        val responseParameter = getQueryParameter("response")
                        assertNotNull(responseParameter)
                        val encryptedJwt = responseParameter.assertIsJwtEncryptedWithVerifiersPublicKey()
                        assertEquals(Base64URL.encode(verifierRequest.nonce), encryptedJwt.header.agreementPartyVInfo)
                        assertEquals(Base64URL.encode("dummy_apu"), encryptedJwt.header.agreementPartyUInfo)

                        val errorClam = encryptedJwt.jwtClaimsSet.getStringClaim("error")
                        val state = encryptedJwt.jwtClaimsSet.getStringClaim("state")

                        assertNotNull(errorClam)
                        assertEquals("access_denied", errorClam)
                        assertEquals(state, errorClam)
                    }
                }

                test(genState()) {}
                test {}
            }

        @Test
        fun `unencrypted errors are sent when using query_jwt`() {
            fun test(
                state: String? = null,
                asserter: URI.(URI.() -> Unit) -> Unit,
            ) {
                val data =
                    AuthorizationResponsePayload.InvalidRequest(
                        MissingNonce,
                        generateNonce(),
                        state,
                        VerifierId(ClientIdPrefix.PreRegistered, "client_id"),
                    )
                val response =
                    AuthorizationResponse.QueryJwt(redirectUriBase, data, responseEncryptionSpecification = null)
                val redirectURI = response.encodeRedirectURI()

                redirectURI.asserter {
                    val expectedErrorCode = AuthorizationRequestErrorCode.fromError(data.error)
                    assertEquals(expectedErrorCode.code, getQueryParameter("error"))
                }
            }

            genState().let { state -> test(state) { assertQueryURIContainsStateAnd(state, it) } }
            test { assertQueryURIDoesNotContainStateAnd(it) }
        }

        private fun URI.assertQueryURIContainsStateAnd(
            expectedState: String,
            assertions: URI.() -> Unit,
        ) {
            assertQueryURI {
                assertions(this)
                assertEquals(expectedState, getQueryParameter("state"))
            }
        }

        private fun URI.assertQueryURIDoesNotContainStateAnd(assertions: URI.() -> Unit) {
            assertQueryURI {
                assertions(this)
                assertNull(getQueryParameter("state"))
            }
        }

        private fun URI.assertQueryURI(assertions: URI.() -> Unit) {
            assertions(this)
        }
    }

    @Nested
    @DisplayName("... as url fragment")
    inner class FragmentResponse {
        private val redirectUriBase = URI("https://foo.bar")

        @Test
        fun `when no consensus, fragment must contain an error`() {
            fun test(
                state: String? = null,
                asserter: URI.((Map<String, String>) -> Unit) -> Unit,
            ) {
                val data =
                    AuthorizationResponsePayload.NoConsensusResponseData(
                        generateNonce(),
                        state,
                        VerifierId(ClientIdPrefix.PreRegistered, "client_id"),
                    )
                val response = AuthorizationResponse.Fragment(redirectUri = redirectUriBase, data = data)

                response
                    .encodeRedirectURI()
                    .asserter { fragmentData ->
                        assertEquals(AuthorizationRequestErrorCode.ACCESS_DENIED.code, fragmentData["error"])
                    }
            }

            genState().let { state -> test(state) { assertFragmentURIContainsStateAnd(state, it) } }
            test { assertFragmentURIDoesNotContainStateAnd(it) }
        }

        @Test
        fun `when invalid request, fragment must contain an error`() {
            fun test(
                state: String? = null,
                asserter: URI.((Map<String, String>) -> Unit) -> Unit,
            ) {
                val data =
                    AuthorizationResponsePayload.InvalidRequest(
                        MissingNonce,
                        generateNonce(),
                        state,
                        VerifierId(ClientIdPrefix.PreRegistered, "client_id"),
                    )
                val response = AuthorizationResponse.Fragment(redirectUri = redirectUriBase, data = data)

                response
                    .encodeRedirectURI()
                    .asserter { fragmentData ->
                        val expectedErrorCode = AuthorizationRequestErrorCode.fromError(data.error)
                        assertEquals(expectedErrorCode.code, fragmentData["error"])
                    }
            }

            genState().let { state -> test(state) { assertFragmentURIContainsStateAnd(state, it) } }
            test { assertFragmentURIDoesNotContainStateAnd(it) }
        }

        @Test
        fun `when fragment_jwt with encryption and negative consensus, redirect_uri must contain ACCESS_DENIED in response`() =
            runTest {
                suspend fun test(
                    state: String? = null,
                    asserter: URI.(URI.() -> Unit) -> Unit,
                ) {
                    val verifierRequest =
                        Verifier.createOpenId4VPRequest(
                            Verifier.metaDataRequestingEncryptedResponse,
                            ResponseMode.FragmentJwt("https://respond.here".asHttpsURL().getOrThrow().toURI()),
                            state,
                        )

                    val outcome =
                        HttpClient().use { httpClient ->
                            val dispatcher = DefaultDispatcherOverHttp(httpClient)
                            dispatcher.dispatch(
                                verifierRequest,
                                Consensus.NegativeConsensus,
                                EncryptionParameters.DiffieHellman(Base64URL.encode("dummy_apu")),
                            )
                        }

                    assertIs<DispatchOutcome.RedirectURI>(outcome)

                    outcome.value.asserter {
                        val responseParameter = getQueryParameter("response")
                        assertNotNull(responseParameter)
                        val encryptedJwt = responseParameter.assertIsJwtEncryptedWithVerifiersPublicKey()
                        assertEquals(Base64URL.encode(verifierRequest.nonce), encryptedJwt.header.agreementPartyVInfo)
                        assertEquals(Base64URL.encode("dummy_apu"), encryptedJwt.header.agreementPartyUInfo)

                        val errorClam = encryptedJwt.jwtClaimsSet.getStringClaim("error")
                        val state = encryptedJwt.jwtClaimsSet.getStringClaim("state")

                        assertNotNull(errorClam)
                        assertEquals("access_denied", errorClam)
                        assertEquals(state, errorClam)
                    }
                }

                test(genState()) {}
                test {}
            }

        @Test
        fun `unencrypted errors are sent when using fragment_jwt`() {
            fun test(
                state: String? = null,
                asserter: URI.((Map<String, String>) -> Unit) -> Unit,
            ) {
                val data =
                    AuthorizationResponsePayload.InvalidRequest(
                        MissingNonce,
                        generateNonce(),
                        state,
                        VerifierId(ClientIdPrefix.PreRegistered, "client_id"),
                    )
                val response =
                    AuthorizationResponse.FragmentJwt(redirectUriBase, data, responseEncryptionSpecification = null)

                response
                    .encodeRedirectURI()
                    .asserter { fragmentData ->
                        val expectedErrorCode = AuthorizationRequestErrorCode.fromError(data.error)
                        assertEquals(expectedErrorCode.code, fragmentData["error"])
                    }
            }

            genState().let { state -> test(state) { assertFragmentURIContainsStateAnd(state, it) } }
            test { assertFragmentURIDoesNotContainStateAnd(it) }
        }

        private fun URI.assertFragmentURIContainsStateAnd(
            expectedState: String,
            assertions: (Map<String, String>) -> Unit,
        ) {
            assertFragmentURI {
                assertions(it)
                assertEquals(expectedState, it["state"])
            }
        }

        private fun URI.assertFragmentURIDoesNotContainStateAnd(assertions: (Map<String, String>) -> Unit) {
            assertFragmentURI {
                assertions(it)
                assertNull(it["state"])
            }
        }

        private fun URI.assertFragmentURI(assertions: (Map<String, String>) -> Unit) {
            assertNotNull(rawFragment)
            val map = rawFragment.parseUrlEncodedParameters().toMap().mapValues { it.value.first() }
            map.also(assertions)
        }
    }

    @Nested
    @DisplayName("... via DC API")
    inner class DcApiResponse {
        private fun createResolvedRequestObject(
            validatedClientMetaData: ValidatedClientMetaData?,
            query: DCQL,
            state: String,
            responseMode: ResponseMode,
        ): ResolvedRequestObject =
            ResolvedRequestObject(
                client = Client.Origin(Verifier.CLIENT_ORIGINAL_ID),
                query = query,
                vpFormatsSupported =
                    VpFormatsSupported(
                        msoMdoc =
                            VpFormatsSupported.MsoMdoc(
                                issuerAuthAlgorithms = listOf(CoseAlgorithm(-7)),
                                deviceAuthAlgorithms = listOf(CoseAlgorithm(-7)),
                            ),
                    ),
                nonce = "0S6_WzA2Mj",
                responseMode = responseMode,
                state = state,
                responseEncryptionSpecification = validatedClientMetaData?.responseEncryptionSpecification,
                transactionData = null,
                verifierInfo = null,
            )

        @Test
        fun `if response mode is dc_api, positive consensus is assembled as vp_token JsonObject`() =
            runTest {
                val dcApiDispatcher = DefaultDCApiResponseBuilder()

                val state = genState()

                val query =
                    DCQL(
                        credentials = Credentials(testCredentialQuery()),
                    )

                val resolvedRequestObject =
                    createResolvedRequestObject(
                        validatedClientMetaData = null,
                        query = query,
                        state = state,
                        responseMode = ResponseMode.DCApi,
                    )

                val consensus =
                    Consensus.PositiveConsensus(
                        VerifiablePresentations(
                            mapOf(
                                QueryId("my_credential") to listOf(VerifiablePresentation.Generic("dummy_vp_token")),
                            ),
                        ),
                    )

                val dcApiResponse = dcApiDispatcher.assembleResponse(resolvedRequestObject, consensus)

                val vpToken = dcApiResponse.get("vp_token")
                assertNotNull(vpToken)
                assertIs<JsonObject>(vpToken)

                val queryIdResponse = vpToken.get("my_credential")
                assertNotNull(queryIdResponse)
                assertIs<JsonArray>(queryIdResponse)

                val stateInResponse = dcApiResponse.get("state")
                assertNotNull(stateInResponse)
                assertIs<JsonPrimitive>(stateInResponse)
                assertEquals(state, stateInResponse.content)
            }

        @Test
        fun `if response mode is dc_api jwt, positive consensus is assembled as an encrypted response embedded in JsonObject`() =
            runTest {
                val dcApiDispatcher = DefaultDCApiResponseBuilder()

                val state = genState()

                val query =
                    DCQL(
                        credentials = Credentials(testCredentialQuery()),
                    )

                val clientMetadataValidated =
                    ClientMetaDataValidator.validateClientMetaData(
                        Verifier.metaDataRequestingEncryptedResponse,
                        ResponseMode.DCApiJwt,
                        query,
                        Wallet.config.responseEncryptionConfiguration,
                        Wallet.config.vpFormatsSupported,
                    )

                val resolvedRequestObject =
                    createResolvedRequestObject(
                        validatedClientMetaData = clientMetadataValidated,
                        query = query,
                        state = state,
                        responseMode = ResponseMode.DCApiJwt,
                    )

                val consensus =
                    Consensus.PositiveConsensus(
                        VerifiablePresentations(
                            mapOf(
                                QueryId("my_credential") to listOf(VerifiablePresentation.Generic("dummy_vp_token")),
                            ),
                        ),
                    )

                val apu = "dummy_apu"
                val dcApiResponse =
                    dcApiDispatcher.assembleResponse(
                        resolvedRequestObject,
                        consensus,
                        EncryptionParameters.DiffieHellman(Base64URL.encode(apu)),
                    )

                val response = dcApiResponse.get("response")
                assertNotNull(response)
                assertIs<JsonPrimitive>(response)

                val encryptedResponse = response.content.assertIsJwtEncryptedWithVerifiersPublicKey()
                assertEquals(
                    Base64URL.encode(resolvedRequestObject.nonce),
                    encryptedResponse.header.agreementPartyVInfo,
                )
                assertEquals(Base64URL.encode(apu), encryptedResponse.header.agreementPartyUInfo)

                val vpTokenJO = encryptedResponse.jwtClaimsSet.getJSONObjectClaim("vp_token")
                assertNotNull(vpTokenJO)

                val queryIdResponse = vpTokenJO.get("my_credential")
                assertNotNull(queryIdResponse)
                assertIs<List<String>>(queryIdResponse)

                val stateInResponse = encryptedResponse.jwtClaimsSet.getStringClaim("state")
                assertNotNull(stateInResponse)
                assertEquals(state, stateInResponse)
            }

        @Test
        fun `if response dc_api, negative consensus is assembled as JsonObject`() =
            runTest {
                val dcApiDispatcher = DefaultDCApiResponseBuilder()

                val state = genState()

                val query =
                    DCQL(
                        credentials = Credentials(testCredentialQuery()),
                    )

                val resolvedRequestObject =
                    createResolvedRequestObject(
                        validatedClientMetaData = null,
                        query = query,
                        state = state,
                        responseMode = ResponseMode.DCApi,
                    )

                val dcApiResponse = dcApiDispatcher.assembleResponse(resolvedRequestObject, Consensus.NegativeConsensus)
                val error = dcApiResponse.get("error")
                assertNotNull(error)
                assertIs<JsonPrimitive>(error)
                assertEquals("access_denied", error.content)

                val stateInResponse = dcApiResponse.get("state")
                assertNotNull(stateInResponse)
                assertIs<JsonPrimitive>(stateInResponse)
                assertEquals(state, stateInResponse.content)
            }

        @Test
        fun `dc api errors are assembled as json objects`() {
            val dcApiDispatcher = DefaultDCApiResponseBuilder()
            val validationError = RequestValidationError.UnexpectedOrigin
            val errorResponse = dcApiDispatcher.assembleErrorResponse(validationError)

            val error = errorResponse.get("error")
            assertNotNull(error)
            assertIs<JsonPrimitive>(error)
            assertEquals("invalid_request", error.content)
        }
    }
}

private fun JWTClaimsSet.vpTokenClaim(): JsonElement? = Json.parseToJsonElement(toString()).jsonObject["vp_token"]

private fun URI.getQueryParameter(name: String): String? = rawQuery.parseUrlEncodedParameters().toMap().mapValues { it.value.first() }[name]

private fun testCredentialQuery(): CredentialQuery =
    CredentialQuery(
        QueryId("my_credential"),
        Format.SdJwtVc,
        meta =
            JsonObject(
                mapOf(
                    "vct_values" to
                        JsonArray(
                            listOf(
                                JsonPrimitive("https://credentials.example.com/identity_credential"),
                            ),
                        ),
                ),
            ),
        claims =
            listOf(
                ClaimsQuery(
                    path = ClaimPath(listOf(Claim("last_name"))),
                ),
                ClaimsQuery(
                    path = ClaimPath(listOf(Claim("first_name"))),
                ),
                ClaimsQuery(
                    path = ClaimPath(listOf(Claim("address"), Claim("street_address"))),
                ),
            ),
    )
