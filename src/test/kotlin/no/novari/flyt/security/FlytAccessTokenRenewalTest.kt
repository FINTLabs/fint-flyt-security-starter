package no.novari.flyt.security

import com.sun.net.httpserver.HttpExchange
import com.sun.net.httpserver.HttpServer
import no.novari.flyt.security.support.TestTokens
import org.assertj.core.api.Assertions.assertThat
import org.assertj.core.api.Assertions.assertThatThrownBy
import org.junit.jupiter.api.AfterEach
import org.junit.jupiter.api.Test
import org.springframework.beans.factory.annotation.Autowired
import org.springframework.boot.test.context.SpringBootTest
import org.springframework.http.HttpStatus
import org.springframework.mock.web.MockHttpServletRequest
import org.springframework.security.core.context.SecurityContextHolder
import org.springframework.security.oauth2.jwt.Jwt
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationToken
import org.springframework.test.context.DynamicPropertyRegistry
import org.springframework.test.context.DynamicPropertySource
import org.springframework.web.context.request.RequestContextHolder
import org.springframework.web.context.request.ServletRequestAttributes
import org.springframework.web.server.ResponseStatusException
import java.net.InetAddress
import java.net.InetSocketAddress
import java.util.concurrent.atomic.AtomicInteger

/**
 * The real [FlytAccess] client with its OAuth2 interceptor, against a stub NAM and authorization-service. A token that
 * authorization-service rejects with `401 invalid_token` must be dropped, so the next lookup fetches a new one.
 */
@SpringBootTest
class FlytAccessTokenRenewalTest {
    @Autowired
    private lateinit var flytAccess: FlytAccess

    @AfterEach
    fun tearDown() {
        RequestContextHolder.resetRequestAttributes()
        SecurityContextHolder.clearContext()
    }

    @Test
    fun `a rejected token is replaced on the next lookup`() {
        assertThatThrownBy { inNewRequest { flytAccess.hasSourceApplication(1) } }
            .isInstanceOfSatisfying(ResponseStatusException::class.java) {
                assertThat(it.statusCode).isEqualTo(HttpStatus.SERVICE_UNAVAILABLE)
            }

        assertThat(inNewRequest { flytAccess.hasSourceApplication(1) }).isTrue()
        assertThat(tokensIssued.get()).isEqualTo(2)
    }

    /** [FlytAccess] caches the lookup per request, so each call gets its own request and user. */
    private fun <T> inNewRequest(block: () -> T): T {
        RequestContextHolder.setRequestAttributes(ServletRequestAttributes(MockHttpServletRequest()))
        val jwt =
            Jwt
                .withTokenValue("user-token")
                .header("alg", "none")
                .claim("objectidentifier", OID)
                .build()
        SecurityContextHolder.getContext().authentication = JwtAuthenticationToken(jwt)
        return block()
    }

    companion object {
        private const val OID = "7d9e0d20-2a50-4ca1-9e4f-7c79f5fbe6c0"
        private val tokensIssued = AtomicInteger()

        /** NAM issues token-1, token-2, ...; authorization-service rejects token-1 and accepts the rest. */
        private val stub =
            HttpServer.create(InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0).apply {
                createContext("/token") { exchange ->
                    val token = "token-${tokensIssued.incrementAndGet()}"
                    exchange.respond(200, """{"access_token":"$token","token_type":"Bearer","expires_in":300}""")
                }
                createContext("/api/intern-klient/authorization/users/$OID/source-application-ids") { exchange ->
                    if (exchange.requestHeaders.getFirst("Authorization") == "Bearer token-1") {
                        exchange.responseHeaders.add("WWW-Authenticate", """Bearer error="invalid_token"""")
                        exchange.respond(401, "")
                    } else {
                        exchange.respond(200, "[1]")
                    }
                }
                start()
            }

        private fun HttpExchange.respond(
            status: Int,
            body: String,
        ) {
            val bytes = body.toByteArray()
            responseHeaders.add("Content-Type", "application/json")
            sendResponseHeaders(status, if (bytes.isEmpty()) -1 else bytes.size.toLong())
            responseBody.use { it.write(bytes) }
        }

        @JvmStatic
        @DynamicPropertySource
        fun properties(registry: DynamicPropertyRegistry) {
            TestTokens.register(registry)
            val baseUrl = "http://localhost:${stub.address.port}"
            registry.add("spring.security.oauth2.client.provider.fint-idp.token-uri") { "$baseUrl/token" }
            registry.add("novari.flyt.security.authorization.base-url") { baseUrl }
        }
    }
}
