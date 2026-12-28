package me.capcom.smsgateway.modules.localserver

import android.util.Log
import androidx.test.ext.junit.runners.AndroidJUnit4
import io.ktor.network.tls.certificates.buildKeyStore
import io.ktor.server.application.call
import io.ktor.server.engine.applicationEngineEnvironment
import io.ktor.server.engine.embeddedServer
import io.ktor.server.engine.sslConnector
import io.ktor.server.netty.Netty
import io.ktor.server.response.respondText
import io.ktor.server.routing.get
import io.ktor.server.routing.routing
import kotlinx.coroutines.runBlocking
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.TlsVersion
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.asn1.x509.Extension
import org.bouncycastle.asn1.x509.GeneralName
import org.bouncycastle.asn1.x509.GeneralNames
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import java.io.IOException
import java.math.BigInteger
import java.net.InetAddress
import java.net.UnknownServiceException
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.cert.X509Certificate
import java.util.Date
import java.util.concurrent.TimeUnit
import javax.net.ssl.SSLContext
import javax.net.ssl.TrustManagerFactory
import javax.net.ssl.X509TrustManager

/**
 * Proof of concept: Ktor Netty serving TLS with a self-signed certificate
 * generated on the device.
 */
@RunWith(AndroidJUnit4::class)
class LocalServerTlsTest {
    @Test
    fun ktorCertificatesModule() {
        val keyStore = buildKeyStore {
            certificate(ALIAS) {
                password = PASSWORD
                keySizeInBits = 2048
                domains = emptyList()
                ipAddresses = listOf(InetAddress.getByName(HOST))
            }
        }

        assertHttpsWorks(keyStore)
    }

    @Test
    fun bouncyCastle() {
        val keyPair = KeyPairGenerator.getInstance("RSA").apply { initialize(2048) }.generateKeyPair()
        val name = X500Name("CN=$HOST")
        val now = System.currentTimeMillis()
        val builder = JcaX509v3CertificateBuilder(
            name,
            BigInteger.valueOf(now),
            Date(now - TimeUnit.DAYS.toMillis(1)),
            Date(now + TimeUnit.DAYS.toMillis(30)),
            name,
            keyPair.public,
        ).addExtension(
            Extension.subjectAlternativeName,
            false,
            GeneralNames(GeneralName(GeneralName.iPAddress, HOST)),
        )
        val signer = JcaContentSignerBuilder("SHA256withRSA").build(keyPair.private)
        val certificate = JcaX509CertificateConverter().getCertificate(builder.build(signer))

        val keyStore = KeyStore.getInstance("PKCS12").apply {
            load(null, null)
            setKeyEntry(ALIAS, keyPair.private, PASSWORD.toCharArray(), arrayOf(certificate))
        }

        assertHttpsWorks(keyStore)
    }

    private fun assertHttpsWorks(keyStore: KeyStore) {
        val certificate = keyStore.getCertificate(ALIAS) as X509Certificate
        val server = embeddedServer(Netty, applicationEngineEnvironment {
            sslConnector(
                keyStore = keyStore,
                keyAlias = ALIAS,
                keyStorePassword = { PASSWORD.toCharArray() },
                privateKeyPassword = { PASSWORD.toCharArray() },
            ) {
                host = HOST
                port = 0
            }
            module {
                routing {
                    get("/") { call.respondText(BODY) }
                }
            }
        })

        val client = clientTrusting(certificate)
        server.start(wait = false)
        try {
            val port = runBlocking { server.resolvedConnectors() }.first().port

            client.newCall(Request.Builder().url("https://$HOST:$port/").build())
                .execute()
                .use { response ->
                    assertEquals(200, response.code)
                    assertEquals(BODY, response.body?.string())
                    val handshake = response.handshake
                    assertNotNull(handshake)
                    Log.i(TAG, "TLS ${handshake?.tlsVersion?.javaName} ${handshake?.cipherSuite}, ${certificate.sigAlgName}, keystore ${keyStore.type}")
                    // TLS 1.3 needs API 29+, older versions negotiate TLS 1.2
                    assertTrue(handshake?.tlsVersion in setOf(TlsVersion.TLS_1_2, TlsVersion.TLS_1_3))
                }

            val error = runCatching {
                client.newCall(Request.Builder().url("http://$HOST:$port/").build())
                    .execute()
                    .close()
            }.exceptionOrNull()
            Log.i(TAG, "Plain HTTP on TLS port: $error")
            assertNotNull("Plain HTTP request must fail", error)
            assertEquals(true, error is IOException)
            // the failure must come from the server, not from the cleartext policy
            assertFalse(error is UnknownServiceException)
        } finally {
            // close the keep-alive connection first: stopping Netty with an open one
            // throws RejectedExecutionException on the event loop and kills the process
            client.connectionPool.evictAll()
            server.stop(500, 2000)
        }
    }

    private fun clientTrusting(certificate: X509Certificate): OkHttpClient {
        val trustStore = KeyStore.getInstance(KeyStore.getDefaultType()).apply {
            load(null, null)
            setCertificateEntry(ALIAS, certificate)
        }
        val trustManager = TrustManagerFactory
            .getInstance(TrustManagerFactory.getDefaultAlgorithm())
            .apply { init(trustStore) }
            .trustManagers
            .filterIsInstance<X509TrustManager>()
            .first()
        val sslContext = SSLContext.getInstance("TLS").apply {
            init(null, arrayOf(trustManager), null)
        }

        // default hostname verifier: the certificate SAN must match the host
        return OkHttpClient.Builder()
            .sslSocketFactory(sslContext.socketFactory, trustManager)
            .build()
    }

    private companion object {
        const val TAG = "LocalServerTlsTest"
        const val ALIAS = "localserver"
        const val PASSWORD = "test-only"
        const val HOST = "127.0.0.1"
        const val BODY = "pong"
    }
}
