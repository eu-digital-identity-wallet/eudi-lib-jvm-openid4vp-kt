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

import eu.europa.ec.eudi.openid4vp.*
import eu.europa.ec.eudi.openid4vp.internal.jsonSupport
import eu.europa.ec.eudi.openid4vp.internal.response.AuthorizationResponse.*
import io.ktor.client.*
import io.ktor.client.call.*
import io.ktor.client.plugins.*
import io.ktor.client.request.*
import io.ktor.client.statement.*
import io.ktor.http.*
import io.ktor.http.content.*
import io.ktor.utils.io.*
import kotlinx.serialization.json.*
import java.net.URI
import java.net.URL

/**
 * Default implementation of [DispatcherOverHttp]
 */
internal class DefaultDispatcherOverHttp(
    private val httpClient: HttpClient,
) : DispatcherOverHttp,
    ErrorDispatcher {
    override suspend fun post(
        request: ResolvedRequestObject,
        consensus: Consensus,
        encryptionParameters: EncryptionParameters?,
    ): DispatchOutcome.VerifierResponse {
        val response = request.responseWith(consensus, encryptionParameters)
        return doPost(response)
    }

    override suspend fun post(
        error: AuthorizationRequestError,
        errorDispatchDetails: ErrorDispatchDetails,
        encryptionParameters: EncryptionParameters?,
    ): DispatchOutcome.VerifierResponse {
        val response = error.responseWith(errorDispatchDetails, encryptionParameters)
        return doPost(response)
    }

    private suspend fun doPost(response: AuthorizationResponse): DispatchOutcome.VerifierResponse {
        val (responseUri, parameters) = formParameters(response)
        return submitForm(httpClient, responseUri, parameters)
    }

    private fun formParameters(response: AuthorizationResponse): Pair<URL, Parameters> =
        when (response) {
            is DirectPost -> {
                val parameters = parametersOf(null, response.data)
                response.responseUri to parameters
            }

            is DirectPostJwt -> {
                val parameters = parametersOf(response.responseEncryptionSpecification, response.data)
                response.responseUri to parameters
            }

            else -> {
                error("Unexpected response $response")
            }
        }

    /**
     * Submits an HTTP Form to [url] with the provided [parameters].
     */
    @OptIn(InternalAPI::class)
    private suspend fun submitForm(
        httpClient: HttpClient,
        url: URL,
        parameters: Parameters,
    ): DispatchOutcome.VerifierResponse {
        val response =
            httpClient.post(url.toExternalForm()) {
                expectSuccess = false
                body = FormData(parameters)
            }
        val redirectUri = response.parseRedirectUri()
        return when {
            response.status.isSuccess() -> DispatchOutcome.VerifierResponse.Accepted(redirectUri)
            else -> DispatchOutcome.VerifierResponse.Rejected(redirectUri)
        }
    }

    /**
     * Extracts the optional `redirect_uri` returned by the verifier in the response body,
     * as defined by OpenID4VP. The Response URI MAY return the redirect_uri parameter in
     * response to successful Authorization Responses or for Error Responses.
     *
     * OpenID4VP doesn't define the shape of an error response; it only defines that a successful response
     * carries a JSON object with Content-Type `application/json`. Therefore, the body is parsed only when its
     * Content-Type is `application/json` (with any parameters, e.g. `charset`). Any other body
     * (e.g. an HTML error page produced by a reverse proxy) carries no `redirect_uri`.
     */
    @Throws(IllegalArgumentException::class)
    private suspend fun HttpResponse.parseRedirectUri(): URI? {
        val body =
            runCatchingCancellable {
                val body = bodyAsText()
                when {
                    contentType()?.match(ContentType.Application.Json) == true && body.isNotBlank() -> {
                        jsonSupport.decodeFromString<JsonObject>(body)
                    }

                    else -> {
                        null
                    }
                }
            }.getOrElse { ex ->
                val exceptionToRaise =
                    when (ex) {
                        is IllegalArgumentException -> {
                            ex
                        }

                        is NoTransformationFoundException -> {
                            IllegalStateException(
                                "Http client doesn't seem to support content negotiation",
                                ex,
                            )
                        }

                        else -> {
                            IllegalArgumentException("Failed to parse Verifier response", ex)
                        }
                    }
                throw exceptionToRaise
            }
        return body?.let { response ->
            response["redirect_uri"]?.let { redirectUri ->
                require(redirectUri is JsonPrimitive && redirectUri.isString) {
                    "Verifier sent a redirect_uri that is not a string"
                }
                runCatchingCancellable { URI.create(redirectUri.content) }.getOrElse { ex ->
                    throw IllegalArgumentException("Verifier sent a redirect_uri that is not a valid URI", ex)
                }
            }
        }
    }

    override suspend fun encodeRedirectURI(
        request: ResolvedRequestObject,
        consensus: Consensus,
        encryptionParameters: EncryptionParameters?,
    ): DispatchOutcome.RedirectURI {
        val response = request.responseWith(consensus, encryptionParameters)
        return encodeRedirectURI(response)
    }

    override suspend fun encodeRedirectURI(
        error: AuthorizationRequestError,
        errorDispatchDetails: ErrorDispatchDetails,
        encryptionParameters: EncryptionParameters?,
    ): DispatchOutcome.RedirectURI {
        val response = error.responseWith(errorDispatchDetails, encryptionParameters)
        return encodeRedirectURI(response)
    }

    private fun encodeRedirectURI(response: AuthorizationResponse): DispatchOutcome.RedirectURI {
        val uri =
            when (response) {
                is Fragment -> response.encodeRedirectURI()
                is FragmentJwt -> response.encodeRedirectURI()
                is Query -> response.encodeRedirectURI()
                is QueryJwt -> response.encodeRedirectURI()
                else -> error("Unexpected response $response")
            }

        return DispatchOutcome.RedirectURI(uri)
    }
}

internal fun parametersOf(
    responseEncryptionSpecification: ResponseEncryptionSpecification?,
    data: AuthorizationResponsePayload,
): Parameters =
    when {
        null != responseEncryptionSpecification -> {
            val encryptedJwt = responseEncryptionSpecification.encrypt(data)
            DirectPostJwtForm.parametersOf(encryptedJwt)
        }

        else -> {
            DirectPostForm.parametersOf(data)
        }
    }

internal fun Query.encodeRedirectURI(): URI =
    URLBuilder(redirectUri.toString())
        .apply {
            parameters.appendAll(parametersOf(null, data))
        }.build()
        .toURI()

internal fun QueryJwt.encodeRedirectURI(): URI =
    URLBuilder(redirectUri.toString())
        .apply {
            parameters.appendAll(parametersOf(responseEncryptionSpecification, data))
        }.build()
        .toURI()

internal fun Parameters.toFragment(): String =
    entries().flatMap { (key, values) -> values.map { value -> "$key=$value" } }.joinToString("&")

internal fun Fragment.encodeRedirectURI(): URI =
    URLBuilder(redirectUri.toString())
        .apply {
            fragment = parametersOf(null, data).toFragment()
        }.build()
        .toURI()

internal fun FragmentJwt.encodeRedirectURI(): URI =
    URLBuilder(redirectUri.toString())
        .apply {
            fragment = parametersOf(responseEncryptionSpecification, data).toFragment()
        }.build()
        .toURI()

/**
 * An object responsible for encoding a [AuthorizationResponsePayload] into
 * HTTP form
 */
internal object DirectPostForm {
    fun parametersOf(p: AuthorizationResponsePayload): Parameters =
        p.asDispatchingMap().let { map ->
            parameters {
                map.entries.forEach { (name, value) -> append(name, value) }
            }
        }
}

internal fun VerifiablePresentations.asJsonObject(): JsonObject =
    buildJsonObject {
        value.entries
            .forEach { (queryId, verifiablePresentations) ->
                putJsonArray(queryId.value) {
                    verifiablePresentations.forEach { verifiablePresentation ->
                        when (verifiablePresentation) {
                            is VerifiablePresentation.Generic -> add(verifiablePresentation.value)
                            is VerifiablePresentation.JsonObj -> add(verifiablePresentation.value)
                        }
                    }
                }
            }
    }

internal fun VerifiablePresentations.asParam(): String = Json.encodeToString(asJsonObject())

internal object DirectPostJwtForm {
    fun parametersOf(encryptedJwt: Jwt): Parameters =
        Parameters.build {
            append("response", encryptedJwt)
        }
}

/**
 * [OutgoingContent] for `application/x-www-form-urlencoded` formatted requests that use US-ASCII encoding.
 */
internal class FormData(
    val formData: Parameters,
) : OutgoingContent.ByteArrayContent() {
    private val content = formData.formUrlEncode().toByteArray(Charsets.US_ASCII)

    override val contentLength: Long = content.size.toLong()
    override val contentType: ContentType = ContentType.Application.FormUrlEncoded

    override fun bytes(): ByteArray = content
}
