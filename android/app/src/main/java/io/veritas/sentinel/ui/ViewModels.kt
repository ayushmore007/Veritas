package io.veritas.sentinel.ui

import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import io.veritas.sentinel.data.ArenaConfig
import io.veritas.sentinel.data.ArenaResult
import io.veritas.sentinel.data.Explanation
import io.veritas.sentinel.data.ModelInfo
import io.veritas.sentinel.data.MonitorEvent
import io.veritas.sentinel.data.ScanSummary
import io.veritas.sentinel.data.SiteReport
import io.veritas.sentinel.data.SettingsStore
import io.veritas.sentinel.data.Status
import io.veritas.sentinel.data.TriageMetrics
import io.veritas.sentinel.data.Verdict
import io.veritas.sentinel.data.VeritasApi
import kotlinx.coroutines.Job
import kotlinx.coroutines.async
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import okhttp3.sse.EventSource

/** The three states of anything fetched from the server. */
sealed interface Load<out T> {
    data object Idle : Load<Nothing>
    data object Loading : Load<Nothing>
    data class Ready<T>(val value: T) : Load<T>
    data class Failed(val message: String) : Load<Nothing>
}

private fun Throwable.userMessage() = message?.takeIf { it.isNotBlank() } ?: "Unexpected error."

data class Overview(
    val status: Status,
    val model: ModelInfo?,
    val triage: TriageMetrics?,
    val scans: List<ScanSummary>,
)

class OverviewViewModel(private val api: VeritasApi) : ViewModel() {
    private val _state = MutableStateFlow<Load<Overview>>(Load.Loading)
    val state: StateFlow<Load<Overview>> = _state.asStateFlow()

    init { refresh() }

    fun refresh() {
        _state.value = Load.Loading
        viewModelScope.launch {
            _state.value = try {
                // Status decides reachability; the rest are optional panels.
                val status = api.status()
                val model = async { runCatching { api.model() }.getOrNull() }
                val triage = async { runCatching { api.triageMetrics() }.getOrNull() }
                val scans = async { runCatching { api.scanHistory() }.getOrDefault(emptyList()) }
                Load.Ready(Overview(status, model.await(), triage.await(), scans.await()))
            } catch (e: Exception) {
                Load.Failed(e.userMessage())
            }
        }
    }
}

data class MonitorState(
    val connected: Boolean = false,
    val running: Boolean = false,
    val error: String? = null,
    val events: List<MonitorEvent> = emptyList(),
    val counts: Map<Verdict, Int> = emptyMap(),
    val tripwires: Int = 0,
)

class MonitorViewModel(private val api: VeritasApi) : ViewModel() {
    private val _state = MutableStateFlow(MonitorState())
    val state: StateFlow<MonitorState> = _state.asStateFlow()
    private var source: EventSource? = null

    /** Bumped on every start/stop so callbacks from a cancelled stream are ignored. */
    @Volatile private var generation = 0

    fun start() {
        // Checked on `running`, not `source`: a stream can fail before `source` is assigned.
        if (_state.value.running) return
        source?.cancel()
        _state.update { it.copy(running = true, error = null) }
        val mine = ++generation
        source = api.monitor(
            onEvent = { event ->
                if (mine != generation) return@monitor
                _state.update { s ->
                    s.copy(
                        events = (listOf(event) + s.events).take(MAX_EVENTS),
                        counts = s.counts + (event.verdict to (s.counts[event.verdict] ?: 0) + 1),
                        tripwires = s.tripwires + if (event.tripwire) 1 else 0,
                    )
                }
            },
            onState = { connected, error ->
                if (mine != generation) {
                    // A stopped stream reporting its own cancellation.
                } else if (connected) {
                    _state.update { it.copy(connected = true, error = null) }
                } else {
                    source = null
                    _state.update { it.copy(connected = false, running = false, error = error) }
                }
            },
        )
    }

    fun stop() {
        generation++
        source?.cancel()
        source = null
        _state.update { it.copy(running = false, connected = false) }
    }

    fun clear() = _state.update { it.copy(events = emptyList(), counts = emptyMap(), tripwires = 0) }

    override fun onCleared() = stop()

    private companion object {
        const val MAX_EVENTS = 200
    }
}

class ArenaViewModel(private val api: VeritasApi) : ViewModel() {
    private val _config = MutableStateFlow(ArenaConfig())
    val config: StateFlow<ArenaConfig> = _config.asStateFlow()
    private val _result = MutableStateFlow<Load<ArenaResult>>(Load.Idle)
    val result: StateFlow<Load<ArenaResult>> = _result.asStateFlow()
    private var job: Job? = null

    fun update(transform: (ArenaConfig) -> ArenaConfig) = _config.update(transform)

    fun run() {
        job?.cancel()
        _result.value = Load.Loading
        job = viewModelScope.launch {
            _result.value = try {
                Load.Ready(api.arena(_config.value))
            } catch (e: Exception) {
                Load.Failed(e.userMessage())
            }
        }
    }
}

class InspectViewModel(private val api: VeritasApi) : ViewModel() {
    private val _state = MutableStateFlow<Load<Explanation>>(Load.Idle)
    val state: StateFlow<Load<Explanation>> = _state.asStateFlow()
    private var job: Job? = null

    /** `flowId` null or blank asks the server for a random flow. */
    fun inspect(flowId: String?) {
        job?.cancel()
        _state.value = Load.Loading
        job = viewModelScope.launch {
            _state.value = try {
                Load.Ready(api.explain(flowId))
            } catch (e: Exception) {
                Load.Failed(e.userMessage())
            }
        }
    }
}

class SettingsViewModel(private val api: VeritasApi, private val settings: SettingsStore) : ViewModel() {
    private val _test = MutableStateFlow<Load<Status>>(Load.Idle)
    val test: StateFlow<Load<Status>> = _test.asStateFlow()

    val url get() = settings.baseUrl
    val key get() = settings.apiKey
    val usingHosted get() = settings.usingHosted

    /** Saves a custom server, then checks it answers with those settings. */
    fun saveAndTest(url: String, key: String) {
        settings.baseUrl = url
        settings.apiKey = key
        check()
    }

    /** Back to the hosted demo, forgetting any custom server and key. */
    fun useHosted() {
        settings.resetToHosted()
        check()
    }

    fun check() {
        _test.value = Load.Loading
        viewModelScope.launch {
            _test.value = try {
                Load.Ready(api.status())
            } catch (e: Exception) {
                Load.Failed(e.userMessage())
            }
        }
    }
}

class ScanViewModel(private val api: VeritasApi) : ViewModel() {
    private val _state = MutableStateFlow<Load<SiteReport>>(Load.Idle)
    val state: StateFlow<Load<SiteReport>> = _state.asStateFlow()

    /** The score before the latest re-scan, so the screen can show "60 → 85". */
    private val _before = MutableStateFlow<Int?>(null)
    val before: StateFlow<Int?> = _before.asStateFlow()
    private var job: Job? = null

    fun scan(target: String, rescan: Boolean = false) {
        _before.value = if (rescan) (_state.value as? Load.Ready)?.value?.score else null
        job?.cancel()
        _state.value = Load.Loading
        job = viewModelScope.launch {
            _state.value = try {
                Load.Ready(api.scanSite(target))
            } catch (e: Exception) {
                Load.Failed(e.userMessage())
            }
        }
    }
}
