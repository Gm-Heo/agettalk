package io.initl.agettalk.security

/**
 * One prompt-showing channel call at a time (`approvalKey.create`/`sign`, `appLock.authenticate`),
 * answered exactly once. The glue of [SecurityChannels], kept free of Android and Flutter types so
 * the JVM tests cover it.
 *
 * - A second call while one is in flight is `busy`.
 * - The outcome may arrive on any thread; it is handed to [post] (the main thread) and replied
 *   there, once. Later outcomes for the same call are dropped.
 * - If `begin` throws, the call is no longer in flight and the error is the reply (by the caller),
 *   unless an outcome was already replied, in which case the error is dropped.
 * - [dispose] (engine shutdown) ends the in-flight call without a reply (Dart is gone) and refuses
 *   new ones; the caller also cancels the prompt that is showing.
 *
 * Main thread only, except the outcome callback.
 */
internal class PromptGate(private val post: (() -> Unit) -> Unit) {
    private class Call {
        var replied = false
    }

    private var current: Call? = null
    private var disposed = false

    val busy: Boolean get() = current != null

    /**
     * Starts one call. [begin] gets the outcome callback; [reply] is called at most once, on the
     * main thread. Throws `busy`, or whatever [begin] threw before replying.
     */
    fun <T> start(begin: ((Result<T>) -> Unit) -> Unit, reply: (Result<T>) -> Unit) {
        if (disposed) fail(ErrorCodes.INTERNAL)
        if (current != null) fail(ErrorCodes.BUSY)
        val call = Call()
        current = call
        try {
            begin { outcome ->
                post {
                    if (current !== call || call.replied) return@post
                    call.replied = true
                    current = null
                    reply(outcome)
                }
            }
        } catch (e: Exception) {
            if (current === call) current = null
            if (call.replied) return
            // Any outcome posted later is dropped: the thrown error is the one reply.
            call.replied = true
            throw e
        }
    }

    fun dispose() {
        disposed = true
        current?.replied = true
        current = null
    }
}
