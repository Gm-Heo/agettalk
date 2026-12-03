package io.initl.agettalk.security

/**
 * Tells every Flutter engine in the process to close connections whose identity was replaced or
 * removed, not just the engine that did it. Main thread only.
 */
internal object RetiredIdentities {
    /** Closes every connection whose key alias matches [isRetired]. */
    fun interface Listener {
        fun close(isRetired: (alias: String) -> Boolean)
    }

    private val listeners = LinkedHashSet<Listener>()

    fun register(listener: Listener) {
        listeners.add(listener)
    }

    fun unregister(listener: Listener) {
        listeners.remove(listener)
    }

    /** Retires every identity of [bridgeId] except [activeAlias]; null retires all of them. */
    fun retire(bridgeId: String, activeAlias: String?) {
        listeners.toList().forEach { listener ->
            listener.close { KeyAliases.bridgeIdOf(it) == bridgeId && it != activeAlias }
        }
    }
}
