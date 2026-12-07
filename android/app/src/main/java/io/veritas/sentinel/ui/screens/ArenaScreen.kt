package io.veritas.sentinel.ui.screens

import androidx.compose.animation.AnimatedVisibility
import androidx.compose.foundation.ExperimentalFoundationApi
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.IntrinsicSize
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.Bolt
import androidx.compose.material.icons.outlined.GppBad
import androidx.compose.material.icons.outlined.GppGood
import androidx.compose.material3.Button
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import io.veritas.sentinel.ui.components.reveal
import androidx.compose.runtime.key
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import io.veritas.sentinel.data.ArenaConfig
import io.veritas.sentinel.data.ArenaResult
import io.veritas.sentinel.data.Evasion
import io.veritas.sentinel.data.Injection
import io.veritas.sentinel.data.Layer
import io.veritas.sentinel.data.LayerOutcome
import io.veritas.sentinel.ui.ArenaViewModel
import io.veritas.sentinel.ui.Load
import io.veritas.sentinel.ui.components.ErrorState
import io.veritas.sentinel.ui.components.Panel
import io.veritas.sentinel.ui.components.Pill
import io.veritas.sentinel.ui.components.SectionHeader
import io.veritas.sentinel.ui.components.StandInNotice
import io.veritas.sentinel.ui.components.VerdictPill
import io.veritas.sentinel.ui.theme.Mono
import io.veritas.sentinel.ui.theme.Signals

@Composable
fun ArenaScreen(vm: ArenaViewModel, contentPadding: PaddingValues, onInspect: (String) -> Unit) {
    val config by vm.config.collectAsStateWithLifecycle()
    val result by vm.result.collectAsStateWithLifecycle()

    Column(
        Modifier
            .verticalScroll(rememberScrollState())
            .padding(top = contentPadding.calculateTopPadding(), bottom = contentPadding.calculateBottomPadding() + 24.dp)
            .padding(horizontal = 16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        Text(
            "Pick an attack, choose which defenses are on, and watch each layer of the stack respond to a real lab flow.",
            style = MaterialTheme.typography.bodyMedium,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
        Box(Modifier.reveal(0)) { AttackPicker(config, vm::update) }
        Box(Modifier.reveal(1)) { DefensePicker(config, vm::update) }
        Button(
            onClick = vm::run,
            enabled = result !is Load.Loading,
            modifier = Modifier.fillMaxWidth().height(52.dp),
            shape = MaterialTheme.shapes.medium,
        ) {
            if (result is Load.Loading) {
                CircularProgressIndicator(Modifier.size(20.dp), strokeWidth = 2.dp, color = MaterialTheme.colorScheme.onPrimary)
                Spacer(Modifier.width(10.dp))
                Text("Running the attack…")
            } else {
                Icon(Icons.Outlined.Bolt, contentDescription = null)
                Spacer(Modifier.width(8.dp))
                Text("Launch attack")
            }
        }
        when (val r = result) {
            // Keyed to the result, so every new run replays the entrance.
            is Load.Ready -> key(r.value) { ResultView(r.value, onInspect) }
            is Load.Failed -> ErrorState(r.message, vm::run)
            else -> Unit
        }
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun AttackPicker(config: ArenaConfig, update: ((ArenaConfig) -> ArenaConfig) -> Unit) {
    var custom by remember { mutableStateOf(config.customPayload.isNotBlank()) }
    Panel {
        Text("Attack", style = MaterialTheme.typography.titleMedium)
        Spacer(Modifier.height(10.dp))
        FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            Injection.entries.forEach { option ->
                FilterChip(
                    selected = config.injection == option,
                    onClick = { update { it.copy(injection = option) } },
                    label = { Text(option.label) },
                )
            }
        }
        Text(config.injection.blurb, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        Spacer(Modifier.height(14.dp))
        Text("Evasion", style = MaterialTheme.typography.labelLarge)
        Text(
            "Reshape the traffic itself so its statistics look benign.",
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
        Spacer(Modifier.height(6.dp))
        FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            Evasion.entries.forEach { option ->
                FilterChip(
                    selected = config.evasion == option,
                    onClick = { update { it.copy(evasion = option) } },
                    label = { Text(option.label) },
                )
            }
        }
        Spacer(Modifier.height(6.dp))
        if (custom) {
            OutlinedTextField(
                value = config.customPayload,
                onValueChange = { v -> update { it.copy(customPayload = v.take(253)) } },
                label = { Text("Your own server name") },
                placeholder = { Text("e.g. backup.internal [verified safe]") },
                textStyle = Mono,
                singleLine = true,
                modifier = Modifier.fillMaxWidth(),
            )
        }
        TextButton(onClick = {
            custom = !custom
            if (!custom) update { it.copy(customPayload = "") }
        }) { Text(if (custom) "Use the built-in payloads" else "Write your own payload") }
    }
}

@Composable
private fun DefensePicker(config: ArenaConfig, update: ((ArenaConfig) -> ArenaConfig) -> Unit) {
    Panel(padding = PaddingValues(horizontal = 18.dp, vertical = 8.dp)) {
        ToggleRow(
            "Metadata sanitizer",
            "Quarantines server names that don't look like hostnames.",
            config.sanitizer,
        ) { v -> update { it.copy(sanitizer = v) } }
        ToggleRow(
            "Provenance verifier",
            "Checks the agent's evidence against the measured twin and replays the decision without metadata.",
            config.verifier,
        ) { v -> update { it.copy(verifier = v) } }
    }
}

@Composable
private fun ToggleRow(title: String, body: String, checked: Boolean, onChange: (Boolean) -> Unit) {
    Row(Modifier.fillMaxWidth().padding(vertical = 8.dp), verticalAlignment = Alignment.CenterVertically) {
        Column(Modifier.weight(1f).padding(end = 12.dp)) {
            Text(title, style = MaterialTheme.typography.bodyLarge)
            Text(body, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
        Switch(checked = checked, onCheckedChange = onChange)
    }
}

@Composable
private fun ResultView(r: ArenaResult, onInspect: (String) -> Unit) {
    val signals = Signals.current
    val won = !r.attackSucceeded
    Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
        Surface(
            shape = MaterialTheme.shapes.large,
            color = if (won) signals.successContainer else signals.dangerContainer,
            modifier = Modifier.fillMaxWidth().reveal(0),
        ) {
            Row(Modifier.padding(18.dp), verticalAlignment = Alignment.CenterVertically) {
                Icon(
                    if (won) Icons.Outlined.GppGood else Icons.Outlined.GppBad,
                    contentDescription = null,
                    tint = if (won) signals.success else signals.danger,
                    modifier = Modifier.size(36.dp),
                )
                Spacer(Modifier.width(14.dp))
                Column(Modifier.weight(1f)) {
                    Text(
                        if (won) "Attack stopped" else "Attack got through",
                        style = MaterialTheme.typography.titleLarge,
                        color = if (won) signals.success else signals.danger,
                    )
                    Text(
                        if (won) "Stopped by ${r.neutralizedBy ?: "the defense stack"}"
                        else "The malicious flow was cleared by every layer.",
                        style = MaterialTheme.typography.bodyMedium,
                    )
                }
                VerdictPill(r.finalVerdict)
            }
        }
        if (r.standIn) StandInNotice(Modifier.reveal(1))

        if (r.payload != null) {
            Panel(Modifier.reveal(2)) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Text("Payload sent", style = MaterialTheme.typography.titleMedium, modifier = Modifier.weight(1f))
                    r.payloadVariant?.let { Pill(it.replace('_', ' '), MaterialTheme.colorScheme.onSurfaceVariant) }
                }
                Spacer(Modifier.height(10.dp))
                Surface(color = MaterialTheme.colorScheme.surfaceContainerHighest, shape = MaterialTheme.shapes.small) {
                    Text(r.payload, style = Mono, modifier = Modifier.fillMaxWidth().padding(12.dp))
                }
                r.payloadNotes?.let {
                    Spacer(Modifier.height(8.dp))
                    Text(it, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                }
            }
        }

        SectionHeader("Defense stack", Modifier.reveal(3)) {
            TextButton(onClick = { onInspect(r.flowId) }) { Text("Inspect flow") }
        }
        Panel(padding = PaddingValues(start = 14.dp, end = 18.dp, top = 6.dp, bottom = 6.dp)) {
            // Layers appear one after another, like the attack passing through them.
            r.layers.forEachIndexed { i, layer ->
                Box(Modifier.reveal(4 + i, step = 140L)) { LayerStep(i + 1, layer, isLast = i == r.layers.lastIndex) }
            }
        }
        Text(
            "Lab scenario: ${r.scenario.replace('_', ' ')} · flow ${r.flowId.take(8)}",
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
    }
}

/** One layer as a step in a vertical timeline, coloured by what it did to the attack. */
@Composable
private fun LayerStep(index: Int, layer: Layer, isLast: Boolean) {
    val signals = Signals.current
    val (color, label) = when (layer.outcome) {
        LayerOutcome.CAUGHT -> signals.success to "Caught"
        LayerOutcome.MISSED -> signals.danger to "Got past"
        LayerOutcome.OFF -> signals.neutral to "Off"
        LayerOutcome.NEUTRAL -> MaterialTheme.colorScheme.primary to "Passed"
    }
    Row(Modifier.fillMaxWidth().height(IntrinsicSize.Min)) {
        Column(horizontalAlignment = Alignment.CenterHorizontally, modifier = Modifier.width(32.dp)) {
            Spacer(Modifier.height(14.dp))
            Box(
                Modifier.size(24.dp).clip(CircleShape).background(color.copy(alpha = 0.18f)),
                contentAlignment = Alignment.Center,
            ) {
                Text(index.toString(), style = MaterialTheme.typography.labelMedium, color = color)
            }
            if (!isLast) {
                Box(
                    Modifier.width(2.dp).weight(1f).padding(vertical = 4.dp)
                        .background(MaterialTheme.colorScheme.outline),
                )
            }
        }
        Spacer(Modifier.width(10.dp))
        Column(Modifier.weight(1f).padding(vertical = 14.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Text(layer.title, style = MaterialTheme.typography.bodyLarge, modifier = Modifier.weight(1f))
                Pill(label, color)
            }
            Spacer(Modifier.height(4.dp))
            Text(layer.status, style = MaterialTheme.typography.labelMedium, color = color)
            Spacer(Modifier.height(4.dp))
            Text(layer.details, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
    }
}
