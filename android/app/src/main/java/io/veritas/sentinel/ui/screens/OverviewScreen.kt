package io.veritas.sentinel.ui.screens

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import io.veritas.sentinel.data.ModelInfo
import io.veritas.sentinel.data.ScanSummary
import io.veritas.sentinel.data.Status
import io.veritas.sentinel.data.TriageMetrics
import io.veritas.sentinel.ui.Load
import io.veritas.sentinel.ui.Overview
import io.veritas.sentinel.ui.OverviewViewModel
import io.veritas.sentinel.ui.components.BarRow
import io.veritas.sentinel.ui.components.ErrorState
import io.veritas.sentinel.ui.components.LoadingState
import io.veritas.sentinel.ui.components.Panel
import io.veritas.sentinel.ui.components.Pill
import io.veritas.sentinel.ui.components.SectionHeader
import io.veritas.sentinel.ui.components.StatTile
import io.veritas.sentinel.ui.components.StatusDot
import io.veritas.sentinel.ui.components.featureLabel
import io.veritas.sentinel.ui.components.num
import io.veritas.sentinel.ui.components.pct
import io.veritas.sentinel.ui.components.shortDate
import io.veritas.sentinel.ui.theme.Signals

@Composable
fun OverviewScreen(vm: OverviewViewModel, contentPadding: PaddingValues, onOpenSettings: () -> Unit) {
    val state by vm.state.collectAsStateWithLifecycle()
    when (val s = state) {
        Load.Idle, Load.Loading -> LoadingState("Connecting to Veritas…", Modifier.padding(contentPadding))
        is Load.Failed -> ErrorState(s.message, vm::refresh, Modifier.padding(contentPadding), onOpenSettings)
        is Load.Ready -> OverviewContent(s.value, contentPadding)
    }
}

@Composable
private fun OverviewContent(data: Overview, contentPadding: PaddingValues) {
    LazyColumn(
        contentPadding = PaddingValues(
            start = 16.dp, end = 16.dp,
            top = contentPadding.calculateTopPadding() + 4.dp,
            bottom = contentPadding.calculateBottomPadding() + 24.dp,
        ),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        item { ServerCard(data.status) }
        data.model?.let { model ->
            item { SectionHeader("Flow detector") }
            item { DetectorCard(model) }
            if (model.heldOut.isNotEmpty()) item { RobustnessCard(model) }
            if (model.topFeatures.isNotEmpty()) item { FeaturesCard(model) }
        }
        data.triage?.let { item { SectionHeader("Alert triage") }; item { TriageCard(it) } }
        if (data.scans.isNotEmpty()) {
            item { SectionHeader("Recent scans") }
            item {
                Panel(padding = PaddingValues(horizontal = 18.dp, vertical = 6.dp)) {
                    data.scans.take(6).forEachIndexed { i, scan ->
                        if (i > 0) HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
                        ScanRow(scan)
                    }
                }
            }
        }
    }
}

@Composable
private fun ServerCard(status: Status) {
    val signals = Signals.current
    Panel(color = MaterialTheme.colorScheme.primaryContainer.copy(alpha = 0.35f)) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            StatusDot(if (status.online) signals.success else signals.danger, pulsing = status.online, size = 10.dp)
            Spacer(Modifier.width(10.dp))
            Text(
                if (status.online) "Engine online" else "Engine offline",
                style = MaterialTheme.typography.titleMedium,
                modifier = Modifier.weight(1f),
            )
            if (status.version.isNotBlank()) Pill("v${status.version}", MaterialTheme.colorScheme.onSurfaceVariant)
        }
        Spacer(Modifier.height(4.dp))
        Text(status.engine, style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
        Spacer(Modifier.height(14.dp))
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            Check("Digital twin", status.twinConnected)
            Check("Detector", status.modelReady)
            Check("Verifier", "provenance_grounding_verifier" in status.preventions)
        }
        if (status.authRequired) {
            Spacer(Modifier.height(10.dp))
            Text("API key required", style = MaterialTheme.typography.labelMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
    }
}

@Composable
private fun Check(label: String, ok: Boolean) {
    val signals = Signals.current
    Pill(if (ok) "✓ $label" else "✕ $label", if (ok) signals.success else signals.danger)
}

@Composable
private fun DetectorCard(model: ModelInfo) {
    val signals = Signals.current
    Panel {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Column(Modifier.weight(1f)) {
                Text("Trained flow detector", style = MaterialTheme.typography.titleMedium)
                Text(
                    "${model.estimator.replace('_', ' ')} · ${model.featureCount} features · ${model.trainingSamples} training flows",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
            Box(contentAlignment = Alignment.Center) {
                CircularProgressIndicator(
                    progress = { (model.f1 ?: 0.0).toFloat() },
                    modifier = Modifier.size(56.dp),
                    strokeWidth = 5.dp,
                    trackColor = MaterialTheme.colorScheme.surfaceContainerHighest,
                )
                Text(num(model.f1), style = MaterialTheme.typography.labelLarge)
            }
        }
        Text(
            "F1 on ${model.testFlows} held-out test flows",
            style = MaterialTheme.typography.labelSmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
            modifier = Modifier.align(Alignment.End),
        )
        Spacer(Modifier.height(12.dp))
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            StatTile(
                "Attacks caught", pct(model.recall?.value),
                Modifier.weight(1f),
                supporting = model.recall?.let { "${it.hits} of ${it.total}" },
                accent = signals.success,
            )
            StatTile(
                "False alarms", pct(model.falsePositiveRate?.value, 1),
                Modifier.weight(1f),
                supporting = model.falsePositiveRate?.let { "${it.hits} of ${it.total} benign" },
                accent = signals.warning,
            )
        }
        Spacer(Modifier.height(8.dp))
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            StatTile("Precision", pct(model.precision?.value), Modifier.weight(1f))
            StatTile("ROC AUC", num(model.rocAuc), Modifier.weight(1f))
        }
    }
}

@Composable
private fun RobustnessCard(model: ModelInfo) {
    val signals = Signals.current
    Panel {
        Text("Against unseen evasion", style = MaterialTheme.typography.titleMedium)
        Text(
            "Share of reshaped attacks still caught, for evasion styles kept out of training.",
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
        Spacer(Modifier.height(6.dp))
        model.heldOut.forEach { (name, rate) ->
            BarRow(
                label = name.removeSuffix("_only").replaceFirstChar { it.uppercase() },
                fraction = rate.value.toFloat(),
                valueText = "${rate.hits}/${rate.total}",
                color = if (rate.value >= 0.9) signals.success else signals.warning,
            )
        }
    }
}

@Composable
private fun FeaturesCard(model: ModelInfo) {
    val top = model.topFeatures.take(6)
    val max = top.maxOfOrNull { it.weight }?.takeIf { it > 0 } ?: 1.0
    Panel {
        Text("What the detector looks at", style = MaterialTheme.typography.titleMedium)
        Spacer(Modifier.height(6.dp))
        top.forEach {
            BarRow(featureLabel(it.name), (it.weight / max).toFloat(), num(it.weight, 3), MaterialTheme.colorScheme.primary)
        }
    }
}

@Composable
private fun TriageCard(t: TriageMetrics) {
    val signals = Signals.current
    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
        StatTile("New", t.new.toString(), Modifier.weight(1f), accent = signals.warning)
        StatTile("Investigating", t.investigating.toString(), Modifier.weight(1f))
        StatTile("Confirmed", t.confirmed.toString(), Modifier.weight(1f), accent = signals.danger)
    }
}

@Composable
private fun ScanRow(scan: ScanSummary) {
    val signals = Signals.current
    val color = when {
        scan.score >= 80 -> signals.success
        scan.score >= 50 -> signals.warning
        else -> signals.danger
    }
    Row(Modifier.fillMaxWidth().padding(vertical = 12.dp), verticalAlignment = Alignment.CenterVertically) {
        Box(contentAlignment = Alignment.Center) {
            CircularProgressIndicator(
                progress = { scan.score / 100f },
                modifier = Modifier.size(40.dp),
                color = color,
                strokeWidth = 3.dp,
                trackColor = MaterialTheme.colorScheme.surfaceContainerHighest,
            )
            Text(scan.score.toString(), style = MaterialTheme.typography.labelMedium)
        }
        Spacer(Modifier.width(14.dp))
        Column(Modifier.weight(1f)) {
            Text(scan.host, style = MaterialTheme.typography.bodyLarge, maxLines = 1, overflow = TextOverflow.Ellipsis)
            Text(
                listOfNotNull(
                    shortDate(scan.timestamp),
                    scan.critical.takeIf { it > 0 }?.let { "$it critical" },
                    scan.high.takeIf { it > 0 }?.let { "$it high" },
                ).joinToString(" · "),
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
        Text(
            scan.posture.lowercase().replaceFirstChar { it.uppercase() },
            style = MaterialTheme.typography.labelMedium,
            color = color,
        )
    }
}
