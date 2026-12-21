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

import eu.europa.ec.eudi.openid4vp.RequestValidationError
import kotlin.test.Test
import kotlin.test.assertEquals

class AuthorizationRequestErrorCodeTest {
    /**
     * OpenID4VP 1.0, Section 8.5: an unsupported Client Identifier Prefix, or a Client Identifier
     * that does not belong to its prefix, is reported with `invalid_request`.
     */
    @Test
    fun `client identifier errors are reported as invalid_request`() {
        listOf(
            RequestValidationError.UnsupportedClientIdPrefix,
            RequestValidationError.InvalidClientId,
            RequestValidationError.InvalidClientIdPrefix("cannot be used in unsigned request"),
        ).forEach { error ->
            assertEquals("invalid_request", AuthorizationRequestErrorCode.fromError(error).code, "$error")
        }
    }
}
