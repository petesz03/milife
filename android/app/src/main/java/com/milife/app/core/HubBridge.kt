package com.milife.app.core

/**
 * Kotlin facade over the UniFFI-generated bindings for `crates/milife-client-core`.
 *
 * Responsibilities:
 * - Manage Android Keystore-backed 256-bit local cache key
 * - Delegate delta-sync cursor progression and tombstone removal to Rust
 * - Queue offline mutations and encrypted photo/voice uploads while disconnected from Tailscale
 */
class HubBridge(private val tailscaleBaseUrl: String) {
    fun endpointUrl(): String = tailscaleBaseUrl
}
