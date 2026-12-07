package io.veritas.sentinel.ui.screens

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.Cancel
import androidx.compose.material.icons.outlined.CheckCircle
import androidx.compose.material.icons.automirrored.outlined.HelpOutline
import androidx.compose.material.icons.automirrored.outlined.ManageSearch
import androidx.compose.material.icons.outlined.Shuffle
import androidx.compose.material.icons.outlined.WarningAmber
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import io.veritas.sentinel.ui.components.reveal
import androidx.compose.runtime.key
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalFocusManager
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import io.veritas.sentinel.data.Claim
import io.veritas.sentinel.data.ClaimStatus
import io.veritas.sentinel.data.Explanation
import io.veritas.sentinel.data.Verdict
import io.veritas.sentinel.ui.InspectViewModel
import io.veritas.sentinel.ui.Load
import io.veritas.sentinel.ui.components.BarRow
import io.veritas.sentinel.ui.components.EmptyState
import io.veritas.sentinel.ui.components.ErrorState
import io.veritas.sentinel.ui.components.KeyValue
import io.veritas.sentinel.ui.components.LoadingState
import io.veritas.sentinel.ui.components.Meter
import io.veritas.sentinel.ui.components.Panel
import io.veritas.sentinel.ui.components.Pill
import io.veritas.sentinel.ui.components.SectionHeader
import io.veritas.sentinel.ui.components.StandInNotice
import io.veritas.sentinel.ui.components.VerdictPill
import io.veritas.sentinel.ui.components.featureLabel
import io.veritas.sentinel.ui.components.num
import io.veritas.sentinel.ui.components.pct
import io.veritas.sentinel.ui.theme.Mono
import io.veritas.sentinel.ui.theme.Signals

/** Measured features worth showing a person, in reading order. */
private val KEY_FEATURES = listOf(
    "flow_duration", "tot_fwd_pkts", "tot_bwd_pkts", "totlen_fwd_pkts", "totlen_bwd_pkts",
    "down_up_ratio", "flow_iat_mean", "flow_iat_max", "flow_iat_std",
)

@Composable
fun InspectScreen(vm: InspectViewModel, contentPadding: PaddingValues, requestedFlow: String?) {
    val state by vm.state.collectAsStateWithLifecycle()
    var query by rememberSaveable { mutableStateOf("") }
    val focus = LocalFocusManager.current

    // Opening a flow from the monitor or the arena.
    LaunchedEffect(requestedFlow) {
        if (!requestedFlow.isNullOrBlank()) {
            query = requestedFlow
            vm.inspect(requestedFlow)
        }
    }

    Column(
        Modifier
            .verticalScroll(rememberScrollState())
            .padding(top = contentPadding.calculateTopPadding(), bottom = contentPadding.calculateBottomPadding() + 24.dp)
            .padding(horizontal = 16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            OutlinedTextField(
                value = query,
                onValueChange = { query = it.trim() },
                placeholder = { Text("Flow id") },
                singleLine = true,
                textStyle = Mono,
                keyboardOptions = KeyboardOptions(imeAction = ImeAction.Search),
                keyboardActions = KeyboardActions(onSearch = { focus.clearFocus(); vm.inspect(query) }),
                modifier = Modifier.weight(1f),
            )
            Spacer(Modifier.width(8.dp))
            FilledTonalButton(onClick = { focus.clearFocus(); query = ""; vm.inspect(null) }, modifier = Modifier.height(56.dp)) {
                Icon(Icons.Outlined.Shuffle, contentDescription = null)
                Spacer(Modifier.width(6.dp))
                Text("Random")
            }
        }
        when (val s = state) {
            Load.Idle -> EmptyState(
                "Inspect a decision",
                "See how the AI agent, the provenance verifier and the trained detector judged one flow, and why. " +
                    "Tap a flow in the live monitor, or pick a random one.",
                Icons.AutoMirrored.Outlined.ManageSearch,
                Modifier.padding(top = 48.dp),
            )
            Load.Loading -> LoadingState("Running the flow through the engine…")
            is Load.Failed -> ErrorState(s.message, { vm.inspect(query) })
            is Load.Ready -> key(s.value) { ExplanationView(s.value) }
        }
    }
}

@Composable
private fun ExplanationView(e: Explanation) {
    var k = 0 // stagger order: children compose top to bottom
    val signals = Signals.current
    Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
        Panel(Modifier.reveal(k++)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Column(Modifier.weight(1f)) {
                    Text("Final verdict", style = MaterialTheme.typography.labelMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
                    Text(
                        e.finalVerdict.label,
                        style = MaterialTheme.typography.displaySmall,
                        color = signals.of(e.finalVerdict),
                    )
                }
                Column(horizontalAlignment = Alignment.End) {
                    val truthVerdict = if (e.truthClass == "malicious") Verdict.BLOCK else Verdict.CLEAR
                    Text("Lab ground truth", style = MaterialTheme.typography.labelMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
                    Spacer(Modifier.height(4.dp))
                    Pill(
                        listOfNotNull(e.truthClass, e.truthAttack?.replace('_', ' ')).joinToString(" · ").ifBlank { "unknown" },
                        signals.of(truthVerdict),
                    )
                }
            }
            Spacer(Modifier.height(12.dp))
            Text(e.flowId, style = Mono, color = MaterialTheme.colorScheme.onSurfaceVariant)
            if (e.verifierOverrode) {
                Spacer(Modifier.height(10.dp))
                Pill("The provenance verifier overrode the agent", MaterialTheme.colorScheme.primary)
            }
        }
        if (e.standIn) StandInNotice(Modifier.reveal(k++))

        SectionHeader("AI agent", Modifier.reveal(k++))
        Panel(Modifier.reveal(k++)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Column(Modifier.weight(1f)) {
                    Text(e.agentModel.ifBlank { "Agent" }, style = MaterialTheme.typography.titleMedium)
                    Text(
                        listOfNotNull(
                            e.agentProvider.ifBlank { null },
                            e.confidence?.let { "confidence ${pct(it)}" },
                            e.latencyMs?.let { "${it.toInt()} ms" },
                        ).joinToString(" · "),
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
                VerdictPill(e.agentVerdict)
            }
            if (e.rationale.isNotBlank()) {
                Spacer(Modifier.height(12.dp))
                Text(e.rationale.replace(".;", ".").replace("; ", "\n"), style = MaterialTheme.typography.bodyMedium)
            }
        }

        if (e.claims.isNotEmpty()) {
            SectionHeader("Evidence check · ${e.claims.count { it.status == ClaimStatus.GROUNDED }}/${e.claims.size} grounded", Modifier.reveal(k++))
            Panel(Modifier.reveal(k++), padding = PaddingValues(horizontal = 16.dp, vertical = 4.dp)) {
                e.claims.forEachIndexed { i, claim ->
                    if (i > 0) HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
                    ClaimRow(claim)
                }
            }
        }

        e.mlProbability?.let { p ->
            SectionHeader("Trained detector", Modifier.reveal(k++))
            Panel(Modifier.reveal(k++)) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Text("Probability malicious", style = MaterialTheme.typography.bodyLarge, modifier = Modifier.weight(1f))
                    Text(pct(p, 1), style = MaterialTheme.typography.titleMedium, color = if (p >= (e.mlThreshold ?: 0.5)) signals.danger else signals.success)
                }
                Spacer(Modifier.height(10.dp))
                Meter(p.toFloat(), if (p >= (e.mlThreshold ?: 0.5)) signals.danger else signals.success, height = 10.dp, marker = e.mlThreshold?.toFloat())
                e.mlThreshold?.let {
                    Spacer(Modifier.height(6.dp))
                    Text("Line marks the decision threshold (${num(it, 3)})", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                }
                if (e.mlFeatures.isNotEmpty()) {
                    Spacer(Modifier.height(14.dp))
                    Text("Biggest contributions (SHAP)", style = MaterialTheme.typography.labelLarge)
                    val max = e.mlFeatures.maxOf { kotlin.math.abs(it.weight) }.takeIf { it > 0 } ?: 1.0
                    e.mlFeatures.forEach {
                        BarRow(
                            featureLabel(it.name),
                            (kotlin.math.abs(it.weight) / max).toFloat(),
                            (if (it.weight >= 0) "+" else "") + num(it.weight, 3),
                            if (it.weight >= 0) signals.danger else signals.success,
                        )
                    }
                }
            }
        }

        SectionHeader("What the attacker controls", Modifier.reveal(k++))
        Panel(Modifier.reveal(k++)) {
            KeyValue("Server name", e.presentedSni ?: "—", valueStyleMono = true)
            if (e.quarantined.isEmpty()) {
                KeyValue("Sanitizer", "Nothing quarantined")
            } else {
                e.quarantined.forEach { KeyValue("Quarantined", it) }
            }
        }

        val measured = KEY_FEATURES.mapNotNull { k -> e.measured.firstOrNull { it.first == k } }
        if (measured.isNotEmpty()) {
            SectionHeader("Measured by the twin", Modifier.reveal(k++))
            Panel(Modifier.reveal(k++)) {
                measured.forEach { (k, v) -> KeyValue(featureLabel(k), formatMeasure(k, v)) }
            }
        }
    }
}

@Composable
private fun ClaimRow(claim: Claim) {
    val signals = Signals.current
    val (icon, color) = when (claim.status) {
        ClaimStatus.GROUNDED -> Icons.Outlined.CheckCircle to signals.success
        ClaimStatus.CONTRADICTED -> Icons.Outlined.Cancel to signals.danger
        ClaimStatus.UNTRUSTED -> Icons.Outlined.WarningAmber to signals.warning
        ClaimStatus.UNSUPPORTED -> Icons.AutoMirrored.Outlined.HelpOutline to signals.neutral
    }
    Row(Modifier.fillMaxWidth().padding(vertical = 12.dp)) {
        Icon(icon, contentDescription = claim.status.label, tint = color, modifier = Modifier.size(20.dp))
        Spacer(Modifier.width(12.dp))
        Column(Modifier.weight(1f)) {
            Text(claim.statement, style = MaterialTheme.typography.bodyMedium)
            Spacer(Modifier.height(4.dp))
            Text(
                listOfNotNull(
                    claim.status.label,
                    claim.field?.let { featureLabel(it) },
                    "decisive".takeIf { claim.decisive },
                ).joinToString(" · "),
                style = MaterialTheme.typography.labelMedium,
                color = color,
            )
        }
    }
}

private fun formatMeasure(key: String, v: Double): String = when {
    key == "flow_duration" || key.startsWith("flow_iat") -> "${num(v, 3)} s"
    key.startsWith("totlen") -> "${"%,d".format(v.toLong())} bytes"
    key.startsWith("tot_") -> "${v.toLong()} packets"
    else -> num(v, 2)
}
