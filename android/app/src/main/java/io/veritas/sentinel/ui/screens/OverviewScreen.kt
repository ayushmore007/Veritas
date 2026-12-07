package io.veritas.sentinel.ui.screens

import androidx.compose.foundation.background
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
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import io.veritas.sentinel.data.ModelInfo
import io.veritas.sentinel.data.Rate
import io.veritas.sentinel.data.ScanSummary
import io.veritas.sentinel.data.Status
import io.veritas.sentinel.data.TriageMetrics
import io.veritas.sentinel.ui.Load
import io.veritas.sentinel.ui.Overview
import io.veritas.sentinel.ui.OverviewViewModel
import io.veritas.sentinel.ui.components.BarRow
import io.veritas.sentinel.ui.components.CountUp
import io.veritas.sentinel.ui.components.ErrorState
import io.veritas.sentinel.ui.components.LoadingState
import io.veritas.sentinel.ui.components.Panel
import io.veritas.sentinel.ui.components.Ring
import io.veritas.sentinel.ui.components.SectionHeader
import io.veritas.sentinel.ui.components.StatusDot
import io.veritas.sentinel.ui.components.featureLabel
import io.veritas.sentinel.ui.components.num
import io.veritas.sentinel.ui.components.reveal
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
    var i = 0
    LazyColumn(
        contentPadding = PaddingValues(
            start = 16.dp, end = 16.dp,
            top = contentPadding.calculateTopPadding() + 4.dp,
            bottom = contentPadding.calculateBottomPadding(),
        ),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        i++.let { n -> item { EngineCard(data.status, Modifier.reveal(n)) } }
        data.model?.let { model ->
            i++.let { n -> item { SectionHeader("Flow detector", Modifier.reveal(n)) } }
            i++.let { n -> item { DetectorCard(model, Modifier.reveal(n)) } }
            if (model.heldOut.isNotEmpty()) i++.let { n -> item { RobustnessCard(model, Modifier.reveal(n)) } }
            if (model.topFeatures.isNotEmpty()) i++.let { n -> item { FeaturesCard(model, Modifier.reveal(n)) } }
        }
        data.triage?.let { t ->
            i++.let { n -> item { SectionHeader("Alert triage", Modifier.reveal(n)) } }
            i++.let { n -> item { TriageRow(t, Modifier.reveal(n)) } }
        }
        if (data.scans.isNotEmpty()) {
            i++.let { n -> item { SectionHeader("Recent scans", Modifier.reveal(n)) } }
            i++.let { n ->
                item {
                    Panel(Modifier.reveal(n), padding = PaddingValues(horizontal = 18.dp, vertical = 6.dp)) {
                        data.scans.take(6).forEachIndexed { idx, scan ->
                            if (idx > 0) HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
                            ScanRow(scan)
                        }
                    }
                }
            }
        }
    }
}

/** The hero: a deep-green card with the engine's state. */
@Composable
private fun EngineCard(status: Status, modifier: Modifier = Modifier) {
    val green = Brush.linearGradient(listOf(Color(0xFF142A20), Color(0xFF1F3A2E), Color(0xFF2F5A45)))
    Surface(modifier.fillMaxWidth(), shape = MaterialTheme.shapes.large, color = Color.Transparent) {
        Box(Modifier.background(green).padding(20.dp)) {
            // A soft beige glow in the corner, echoing the website's hero.
            Box(
                Modifier
                    .align(Alignment.TopEnd)
                    .size(120.dp)
                    .clip(CircleShape)
                    .background(Brush.radialGradient(listOf(Color(0x40F4EEE2), Color.Transparent))),
            )
            Column {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    StatusDot(if (status.online) Color(0xFF8FD4A6) else Color(0xFFF09087), pulsing = status.online, size = 10.dp)
                    Spacer(Modifier.width(10.dp))
                    Text(
                        if (status.online) "Engine online" else "Engine offline",
                        style = MaterialTheme.typography.titleMedium,
                        color = Color(0xFFF4EEE2),
                    )
                }
                Spacer(Modifier.height(6.dp))
                Text(
                    status.engine + if (status.version.isNotBlank()) " · v${status.version}" else "",
                    style = MaterialTheme.typography.bodyMedium,
                    color = Color(0xCCF4EEE2),
                )
                Spacer(Modifier.height(16.dp))
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    Check("Twin", status.twinConnected)
                    Check("Detector", status.modelReady)
                    Check("Verifier", "provenance_grounding_verifier" in status.preventions)
                }
                if (status.publicDemo) {
                    Spacer(Modifier.height(12.dp))
                    Text("Public demo · no sign-in needed", style = MaterialTheme.typography.labelMedium, color = Color(0xB3F4EEE2))
                }
            }
        }
    }
}

@Composable
private fun Check(label: String, ok: Boolean) {
    Text(
        (if (ok) "✓ " else "✕ ") + label,
        modifier = Modifier
            .clip(CircleShape)
            .background(Color(0x26F4EEE2))
            .padding(horizontal = 12.dp, vertical = 6.dp),
        style = MaterialTheme.typography.labelMedium,
        color = if (ok) Color(0xFFF4EEE2) else Color(0xFFF09087),
    )
}

@Composable
private fun RateRing(label: String, rate: Rate?, invert: Boolean = false, color: Color, modifier: Modifier = Modifier) {
    val shown = rate?.let { if (invert) it.total - it.hits else it.hits } ?: 0
    val total = rate?.total ?: 0
    Column(modifier, horizontalAlignment = Alignment.CenterHorizontally) {
        Ring(fraction = if (total > 0) shown / total.toFloat() else 0f, color = color, size = 92.dp, stroke = 9.dp) {
            Column(horizontalAlignment = Alignment.CenterHorizontally) {
                CountUp(shown, MaterialTheme.typography.titleLarge)
                Text("of $total", style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
            }
        }
        Spacer(Modifier.height(8.dp))
        Text(label, style = MaterialTheme.typography.labelMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
    }
}

@Composable
private fun DetectorCard(model: ModelInfo, modifier: Modifier = Modifier) {
    val signals = Signals.current
    Panel(modifier) {
        Text("Trained flow detector", style = MaterialTheme.typography.titleLarge)
        Text(
            "${model.estimator.replace('_', ' ')} · ${model.featureCount} features · ${model.trainingSamples} training flows",
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
        Spacer(Modifier.height(18.dp))
        Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceEvenly) {
            RateRing("Attacks caught", model.recall, color = MaterialTheme.colorScheme.primary)
            RateRing("Benign left alone", model.falsePositiveRate, invert = true, color = signals.success)
            RateRing("Precision", model.precision, color = MaterialTheme.colorScheme.secondary)
        }
        Spacer(Modifier.height(14.dp))
        Text(
            "F1 ${num(model.f1)} · ROC AUC ${num(model.rocAuc)} on ${model.testFlows} held-out test flows",
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
    }
}

@Composable
private fun RobustnessCard(model: ModelInfo, modifier: Modifier = Modifier) {
    val signals = Signals.current
    Panel(modifier) {
        Text("Against unseen evasion", style = MaterialTheme.typography.titleLarge)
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
                color = if (rate.value >= 0.9) MaterialTheme.colorScheme.primary else signals.warning,
            )
        }
    }
}

@Composable
private fun FeaturesCard(model: ModelInfo, modifier: Modifier = Modifier) {
    val top = model.topFeatures.take(6)
    val max = top.maxOfOrNull { it.weight }?.takeIf { it > 0 } ?: 1.0
    Panel(modifier) {
        Text("What the detector looks at", style = MaterialTheme.typography.titleLarge)
        Spacer(Modifier.height(6.dp))
        top.forEach {
            BarRow(featureLabel(it.name), (it.weight / max).toFloat(), num(it.weight, 3), MaterialTheme.colorScheme.primary)
        }
    }
}

@Composable
private fun TriageRow(t: TriageMetrics, modifier: Modifier = Modifier) {
    val signals = Signals.current
    Row(modifier, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
        CountTile("New", t.new, Modifier.weight(1f), signals.warning)
        CountTile("Investigating", t.investigating, Modifier.weight(1f), MaterialTheme.colorScheme.onSurface)
        CountTile("Confirmed", t.confirmed, Modifier.weight(1f), signals.danger)
    }
}

@Composable
fun CountTile(label: String, value: Int, modifier: Modifier = Modifier, accent: Color = MaterialTheme.colorScheme.onSurface) {
    Surface(modifier, shape = MaterialTheme.shapes.medium, color = MaterialTheme.colorScheme.surfaceContainerHigh) {
        Column(Modifier.padding(horizontal = 14.dp, vertical = 12.dp)) {
            Text(label, style = MaterialTheme.typography.labelMedium, color = MaterialTheme.colorScheme.onSurfaceVariant, maxLines = 1)
            Spacer(Modifier.height(4.dp))
            CountUp(value, MaterialTheme.typography.headlineSmall, color = accent)
        }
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
        Ring(scan.score / 100f, color, size = 42.dp, stroke = 4.dp) {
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
        Text(scan.posture.lowercase().replaceFirstChar { it.uppercase() }, style = MaterialTheme.typography.labelMedium, color = color)
    }
}
