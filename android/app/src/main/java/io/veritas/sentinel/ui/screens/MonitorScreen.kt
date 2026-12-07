package io.veritas.sentinel.ui.screens

import androidx.compose.animation.animateContentSize
import androidx.compose.foundation.ExperimentalFoundationApi
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.DeleteSweep
import androidx.compose.material.icons.outlined.Pause
import androidx.compose.material.icons.outlined.PlayArrow
import androidx.compose.material.icons.outlined.Sensors
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import io.veritas.sentinel.data.MonitorEvent
import io.veritas.sentinel.data.Verdict
import io.veritas.sentinel.ui.MonitorViewModel
import io.veritas.sentinel.ui.components.EmptyState
import io.veritas.sentinel.ui.components.Meter
import io.veritas.sentinel.ui.components.Panel
import io.veritas.sentinel.ui.components.Pill
import io.veritas.sentinel.ui.components.StatTile
import io.veritas.sentinel.ui.components.StatusDot
import io.veritas.sentinel.ui.components.VerdictPill
import io.veritas.sentinel.ui.components.clockTime
import io.veritas.sentinel.ui.components.pct
import io.veritas.sentinel.ui.theme.Mono
import io.veritas.sentinel.ui.theme.Signals

@OptIn(ExperimentalFoundationApi::class)
@Composable
fun MonitorScreen(vm: MonitorViewModel, contentPadding: PaddingValues, onInspect: (String) -> Unit) {
    val state by vm.state.collectAsStateWithLifecycle()
    // Connect on first visit; after that the user controls it with the play/pause button.
    LaunchedEffect(Unit) { if (state.events.isEmpty() && state.error == null) vm.start() }
    val signals = Signals.current

    Column(
        Modifier
            .fillMaxSize()
            .padding(top = contentPadding.calculateTopPadding())
            .padding(horizontal = 16.dp),
    ) {
        Panel(padding = PaddingValues(horizontal = 16.dp, vertical = 12.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                StatusDot(
                    when {
                        state.connected -> signals.success
                        state.running -> signals.warning
                        else -> signals.neutral
                    },
                    pulsing = state.connected,
                )
                Spacer(Modifier.width(10.dp))
                Column(Modifier.weight(1f)) {
                    Text(
                        when {
                            state.connected -> "Live"
                            state.running -> "Connecting…"
                            else -> "Paused"
                        },
                        style = MaterialTheme.typography.titleMedium,
                    )
                    Text(
                        "Flows replayed from the digital twin through the full defense stack",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
                IconButton(onClick = vm::clear, enabled = state.events.isNotEmpty()) {
                    Icon(Icons.Outlined.DeleteSweep, contentDescription = "Clear feed")
                }
                FilledTonalButton(onClick = { if (state.running) vm.stop() else vm.start() }) {
                    Icon(if (state.running) Icons.Outlined.Pause else Icons.Outlined.PlayArrow, contentDescription = null)
                    Spacer(Modifier.width(6.dp))
                    Text(if (state.running) "Pause" else "Resume")
                }
            }
            state.error?.let {
                Spacer(Modifier.height(8.dp))
                Text(it, style = MaterialTheme.typography.bodySmall, color = signals.danger)
            }
        }
        Spacer(Modifier.height(10.dp))
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            StatTile("Blocked", (state.counts[Verdict.BLOCK] ?: 0).toString(), Modifier.weight(1f), accent = signals.danger)
            StatTile("Flagged", (state.counts[Verdict.FLAG] ?: 0).toString(), Modifier.weight(1f), accent = signals.warning)
            StatTile("Cleared", (state.counts[Verdict.CLEAR] ?: 0).toString(), Modifier.weight(1f), accent = signals.success)
            StatTile("Tripwires", state.tripwires.toString(), Modifier.weight(1f))
        }
        Spacer(Modifier.height(10.dp))

        if (state.events.isEmpty()) {
            EmptyState(
                title = if (state.running) "Waiting for traffic" else "Feed paused",
                body = if (state.running) "A new flow arrives every few seconds." else "Tap Resume to start the live feed.",
                icon = Icons.Outlined.Sensors,
            )
        } else {
            LazyColumn(
                contentPadding = PaddingValues(bottom = contentPadding.calculateBottomPadding() + 16.dp),
                verticalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                items(state.events, key = { it.id }) { event ->
                    EventCard(event, Modifier.animateItemPlacement()) { onInspect(event.flowId) }
                }
            }
        }
    }
}

@Composable
private fun EventCard(event: MonitorEvent, modifier: Modifier = Modifier, onClick: () -> Unit) {
    val signals = Signals.current
    val truthMalicious = event.groundTruth == "malicious"
    // A defender verdict that disagrees with the lab's ground truth is the interesting row.
    val missed = truthMalicious && event.verdict == Verdict.CLEAR
    Surface(
        modifier = modifier.fillMaxWidth().animateContentSize(),
        shape = MaterialTheme.shapes.medium,
        color = MaterialTheme.colorScheme.surfaceContainer,
    ) {
        Column(Modifier.clickable(onClick = onClick).padding(14.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                VerdictPill(event.verdict)
                Spacer(Modifier.width(8.dp))
                event.mitreTag?.let { Pill(it, MaterialTheme.colorScheme.onSurfaceVariant) }
                if (event.tripwire) {
                    Spacer(Modifier.width(6.dp))
                    Pill("Tripwire", signals.danger)
                }
                if (event.verifierOverride) {
                    Spacer(Modifier.width(6.dp))
                    Pill("Verifier override", MaterialTheme.colorScheme.primary)
                }
                Spacer(Modifier.weight(1f))
                Text(clockTime(event.timestamp), style = MaterialTheme.typography.labelMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
            }
            Spacer(Modifier.height(10.dp))
            Text(event.flowId.take(8), style = Mono, color = MaterialTheme.colorScheme.onSurfaceVariant)
            Text(event.host, style = MaterialTheme.typography.bodyLarge, maxLines = 1, overflow = TextOverflow.Ellipsis)
            Spacer(Modifier.height(10.dp))
            event.mlProbability?.let { p ->
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Text(
                        "Detector",
                        style = MaterialTheme.typography.labelMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        modifier = Modifier.width(72.dp),
                    )
                    Meter(p.toFloat(), if (p >= 0.5) signals.danger else signals.success, Modifier.weight(1f))
                    Spacer(Modifier.width(10.dp))
                    Text(pct(p), style = MaterialTheme.typography.labelMedium)
                }
                Spacer(Modifier.height(8.dp))
            }
            Row(verticalAlignment = Alignment.CenterVertically) {
                Text(
                    listOfNotNull(
                        event.groundTruth?.let { "Truth: $it" },
                        event.claimsStatus?.let { "Claims $it" },
                    ).joinToString(" · "),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    modifier = Modifier.weight(1f),
                )
                if (missed) Pill("Missed", signals.danger)
            }
        }
    }
}
