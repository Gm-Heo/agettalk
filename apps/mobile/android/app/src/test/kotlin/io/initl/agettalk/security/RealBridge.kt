package io.initl.agettalk.security

import java.io.Closeable
import java.io.File
import java.io.IOException
import java.math.BigInteger
import java.nio.ByteBuffer
import java.nio.file.Files
import java.security.MessageDigest
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.TimeUnit
import kotlin.concurrent.thread
import org.junit.Assume.assumeTrue
import org.junit.rules.ExternalResource
import org.junit.runners.model.MultipleFailureException

/**
 * TEST ONLY. Runs the real `agettalk-bridge` in a new temporary directory, and afterwards kills
 * only the processes it started and deletes that directory.
 *
 * Without [PROPERTY] the test is skipped. If it is set to anything unusable, the test fails.
 */
class BridgeSandbox : ExternalResource() {
    private lateinit var exe: File
    private val started = mutableListOf<BridgeConsole>()

    lateinit var root: File
        private set

    override fun before() {
        val path = System.getProperty(PROPERTY)
        assumeTrue("opt-in: needs -P$PROPERTY=<absolute path of agettalk-bridge>", path != null)
        exe = File(path!!)
        if (!exe.isAbsolute || !exe.isFile) {
            throw AssertionError("$PROPERTY is not the absolute path of a file: '$path'")
        }
        root = Files.createTempDirectory("agettalk-interop-").toFile().absoluteFile
    }

    /** Port 0 lets the OS choose a free port. The pairing port is always chosen that way. */
    fun start(servicePort: Int = 0): BridgeConsole {
        val console = BridgeConsole(exe, root, servicePort)
        started += console // Before anything else can fail, so that it is always stopped.
        console.awaitStartup()
        return console
    }

    override fun after() {
        val errors = mutableListOf<Throwable>()
        for (console in started) {
            try {
                console.close()
            } catch (e: Throwable) {
                errors += e
            }
        }
        // Virus scanners can briefly hold new files open.
        val deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(10)
        while (!root.deleteRecursively() && System.nanoTime() < deadline) Thread.sleep(100)
        if (root.exists()) errors += AssertionError("temporary directory not deleted: $root")
        MultipleFailureException.assertEmpty(errors)
    }

    companion object {
        const val PROPERTY = "agettalk.bridgeExe"
    }
}

/**
 * TEST ONLY. A running bridge, driven through its stdin console as the PC owner would.
 *
 * The output contains the pairing token. It is never printed, and failure messages only contain
 * [redact]ed lines. If the test JVM dies, the bridge sees the end of its stdin and exits.
 */
class BridgeConsole(exe: File, root: File, servicePort: Int) : Closeable {
    private val process = ProcessBuilder(
        exe.path,
        "--data-dir", File(root, "bridge").path,
        "--service-addr", "127.0.0.1:$servicePort",
        "--pairing-addr", "127.0.0.1:0",
    ).apply {
        redirectErrorStream(true)
        // `--data-dir` already overrides the real one. This is a second safeguard.
        environment()["LOCALAPPDATA"] = File(root, "localappdata").path
    }.start()

    /** Lines that have not been read yet. An empty list marks the end of the output. */
    private val unread = LinkedBlockingQueue<List<String>>()

    /** Everything the bridge has printed so far, logs included. Contains secrets. */
    val history = CopyOnWriteArrayList<String>()

    lateinit var bridgeId: String
        private set
    lateinit var fingerprint: String
        private set
    var servicePort = 0
        private set
    var firstRun = false
        private set

    /** What the console printed before its first help. Contains no token. */
    var startupLines: List<String> = emptyList()
        private set

    init {
        thread(isDaemon = true) {
            try {
                process.inputStream.bufferedReader().forEachLine {
                    history.add(it)
                    unread.add(listOf(it))
                }
            } catch (_: IOException) {
                // The process was killed.
            } finally {
                unread.add(emptyList())
            }
        }
    }

    fun awaitStartup() {
        val banner = readToHelp("startup")
        startupLines = banner
        fun value(label: String) =
            banner.firstOrNull { it.startsWith(label) }?.removePrefix(label)?.trim()
                ?: throw failure("no '$label' at startup")
        bridgeId = value("bridgeId:")
        fingerprint = value("fingerprint:")
        servicePort = value("service:").substringBefore(' ').substringAfterLast(':').toInt()
        firstRun = banner.any { it.startsWith("FIRST RUN") }
    }

    /**
     * Runs one command and returns all of its output, possibly mixed with log lines. The unknown
     * command after it makes the console print its help, which marks the end. So a line that is
     * missing from the result was really not printed.
     */
    fun run(command: String): List<String> {
        write("$command\nend-of-output\n")
        return readToHelp("'${command.substringBefore(' ')}'")
    }

    /** Waits for one log line with all [parts], printed after the first [from] history lines. */
    fun awaitLog(from: Int, vararg parts: String) {
        val deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(WAIT_SECONDS)
        while (history.drop(from).none { line -> parts.all { it in line } }) {
            if (System.nanoTime() > deadline) throw failure("no log line with ${parts.toList()}")
            Thread.sleep(50)
        }
    }

    /** A normal exit, which releases the data directory. */
    fun quit() {
        write("quit\n")
        if (!process.waitFor(WAIT_SECONDS, TimeUnit.SECONDS)) throw failure("did not quit")
        if (process.exitValue() != 0) throw failure("exit code ${process.exitValue()}")
    }

    /** Never touches stdin: a write that is stuck there could block this too. */
    override fun close() {
        process.destroyForcibly()
        if (!process.waitFor(WAIT_SECONDS, TimeUnit.SECONDS)) {
            throw AssertionError("the bridge is still running")
        }
    }

    private fun write(text: String) {
        try {
            process.outputStream.write(text.toByteArray())
            process.outputStream.flush()
        } catch (_: IOException) {
            throw failure("the bridge is not reading its console")
        }
    }

    private fun readToHelp(what: String): List<String> {
        val deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(WAIT_SECONDS)
        val output = mutableListOf<String>()
        while (true) {
            val next = unread.poll(deadline - System.nanoTime(), TimeUnit.NANOSECONDS)
                ?: throw failure("timed out: $what")
            val line = next.firstOrNull() ?: throw failure("the bridge exited: $what")
            if (line.startsWith("commands: ")) return output
            output += line
        }
    }

    private fun failure(what: String) = AssertionError(
        "$what. Last bridge output (redacted):\n" +
            history.toList().takeLast(15).joinToString("\n") { redact(it) },
    )

    companion object {
        private const val WAIT_SECONDS = 20L
        private val LONG_VALUE = Regex("[A-Za-z0-9_-]{40,}")
        private val CODE = Regex("Code: .*")

        /** Hides JSON (the QR payload), tokens, nonces, fingerprints and the code. */
        fun redact(line: String): String =
            if ('{' in line || "pairingToken" in line) {
                "<redacted>"
            } else {
                line.replace(LONG_VALUE, "<redacted>").replace(CODE, "Code: <redacted>")
            }
    }
}

/**
 * TEST ONLY. The commitment and code from PROTOCOL.md §2.1. The app implements these only in
 * Dart (`sas.dart`), which these tests do **not** run. `PairingHashTest` checks this copy against
 * the §9 vectors.
 */
object PairingHash {
    fun commitment(
        bridgeId: String,
        serverSpki: ByteArray,
        deviceSpki: ByteArray,
        clientNonce: ByteArray,
    ): ByteArray = hash(
        "agettalk-commit-v1".toByteArray(),
        bridgeId.toByteArray(),
        serverSpki,
        deviceSpki,
        clientNonce,
    )

    fun sas(
        bridgeId: String,
        serverSpki: ByteArray,
        deviceSpki: ByteArray,
        clientNonce: ByteArray,
        serverNonce: ByteArray,
    ): String {
        val h = hash(
            "agettalk-sas-v2".toByteArray(),
            bridgeId.toByteArray(),
            serverSpki,
            deviceSpki,
            clientNonce,
            serverNonce,
        )
        val number = BigInteger(1, h.copyOf(8)).mod(BigInteger.valueOf(1_000_000))
        return number.toString().padStart(6, '0')
    }

    private fun hash(vararg fields: ByteArray): ByteArray {
        val digest = MessageDigest.getInstance("SHA-256")
        for (field in fields) {
            digest.update(ByteBuffer.allocate(4).putInt(field.size).array())
            digest.update(field)
        }
        return digest.digest()
    }
}
