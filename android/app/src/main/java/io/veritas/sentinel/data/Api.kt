package io.veritas.sentinel.data

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import okhttp3.HttpUrl.Companion.toHttpUrlOrNull
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import okhttp3.Response
import okhttp3.sse.EventSource
import okhttp3.sse.EventSourceListener
import okhttp3.sse.EventSources
import org.json.JSONObject
import java.io.IOException
import java.util.concurrent.TimeUnit

/** A failure worth showing to the user as-is. */
class ApiException(message: String) : Exception(message)

/** Client for the `veritas-api` FastAPI backend (src/veritas/api). */
class VeritasApi(private val settings: SettingsStore) {

    private val client = OkHttpClient.Builder()
        // The hosted demo sleeps when idle; the first request waits while it wakes (up to a minute).
        .connectTimeout(20, TimeUnit.SECONDS)
        .readTimeout(180, TimeUnit.SECONDS)
        .build()

    private val streamClient = client.newBuilder().readTimeout(0, TimeUnit.SECONDS).build()

    private fun request(path: String): Request.Builder {
        val url = (settings.baseUrl + path).toHttpUrlOrNull()
            ?: throw ApiException("\"${settings.baseUrl}\" is not a valid server address. Fix it in Settings.")
        return Request.Builder().url(url).apply {
            if (settings.apiKey.isNotBlank()) header("X-API-Key", settings.apiKey)
        }
    }

    private suspend fun execute(request: Request): JSONObject = withContext(Dispatchers.IO) {
        val response = try {
            client.newCall(request).execute()
        } catch (e: IOException) {
            throw ApiException(
                if (settings.usingHosted) "Can't reach Veritas. Check your internet connection and try again."
                else "Can't reach the server at ${settings.baseUrl}. Make sure it is running and reachable from this phone."
            )
        }
        response.use { parse(it) }
    }

    private fun parse(response: Response): JSONObject {
        val body = response.body?.string().orEmpty()
        val json = runCatching { JSONObject(body) }.getOrNull()
        if (response.isSuccessful && json != null) {
            if (json.has("success") && !json.optBoolean("success")) {
                throw ApiException(json.optString("error").ifBlank { "The server rejected the request." })
            }
            return json
        }
        if (response.code == 401 || response.code == 403) {
            throw ApiException("The server needs an API key. Add it in Settings.")
        }
        if (response.code == 429) throw ApiException("Too many requests. Wait a few seconds and try again.")
        val detail = json?.opt("detail")?.takeIf { it is String } as String?
        throw ApiException(detail ?: json?.optString("error")?.ifBlank { null } ?: "Server error (HTTP ${response.code}).")
    }

    private suspend fun get(path: String) = execute(request(path).get().build())

    private suspend fun post(path: String, body: JSONObject) =
        execute(request(path).post(body.toString().toRequestBody(JSON)).build())

    suspend fun status() = Status.from(get("/api/status"))
    suspend fun model() = ModelInfo.from(get("/api/model"))
    suspend fun triageMetrics() = TriageMetrics.from(get("/api/alerts/triage-metrics"))
    suspend fun scanHistory() = ScanSummary.listFrom(get("/api/scans/history"))

    suspend fun arena(config: ArenaConfig) = ArenaResult.from(
        post(
            "/api/arena/simulate",
            JSONObject()
                .put("injection_type", config.injection.key)
                .put("evasion_type", config.evasion.key)
                .put("custom_payload", config.customPayload.trim())
                .put("enable_sanitizer", config.sanitizer)
                .put("enable_verifier", config.verifier)
        )
    )

    /** Starts a scan and waits for it; scans run as server-side jobs of about ten seconds. */
    suspend fun scanSite(target: String): SiteReport {
        val started = post("/api/scan", JSONObject().put("target", target.trim()).put("async", true))
        started.optJSONObject("report")?.let { return SiteReport.from(it) }
        val id = started.optString("job_id")
        repeat(120) {
            val job = get("/api/scan/jobs/$id").optJSONObject("job") ?: throw ApiException("The scan disappeared on the server.")
            when (job.optString("status")) {
                "completed" -> return SiteReport.from(job.getJSONObject("report"))
                "failed" -> throw ApiException(job.optString("error").ifBlank { "The scan failed." })
            }
            kotlinx.coroutines.delay(1000)
        }
        throw ApiException("The scan is taking too long. Try again.")
    }

    suspend fun explain(flowId: String?) = Explanation.from(
        post("/api/explain", JSONObject().put("flow_id", flowId?.trim()?.ifBlank { null } ?: JSONObject.NULL))
    )

    /**
     * Opens the live monitor stream (server-sent events). Callbacks arrive on an OkHttp thread.
     * Browsers' EventSource cannot send headers, so the server also accepts the key as `?token=`.
     */
    fun monitor(onEvent: (MonitorEvent) -> Unit, onState: (connected: Boolean, error: String?) -> Unit): EventSource? {
        val base = (settings.baseUrl + "/api/monitor/stream").toHttpUrlOrNull() ?: run {
            onState(false, "\"${settings.baseUrl}\" is not a valid server address.")
            return null
        }
        val url = base.newBuilder().apply {
            if (settings.apiKey.isNotBlank()) addQueryParameter("token", settings.apiKey)
        }.build()
        val req = Request.Builder().url(url).header("Accept", "text/event-stream").build()
        return EventSources.createFactory(streamClient).newEventSource(req, object : EventSourceListener() {
            override fun onOpen(eventSource: EventSource, response: Response) = onState(true, null)

            override fun onEvent(eventSource: EventSource, id: String?, type: String?, data: String) {
                if (type == "alert") runCatching { onEvent(MonitorEvent.from(JSONObject(data))) }
            }

            override fun onClosed(eventSource: EventSource) = onState(false, null)

            override fun onFailure(eventSource: EventSource, t: Throwable?, response: Response?) {
                val reason = when (response?.code) {
                    401, 403 -> "The server needs an API key. Add it in Settings."
                    else -> "Live feed disconnected. Check your connection, then tap Resume."
                }
                onState(false, reason)
            }
        })
    }

    private companion object {
        val JSON = "application/json".toMediaType()
    }
}
