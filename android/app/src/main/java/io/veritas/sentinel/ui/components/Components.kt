package io.veritas.sentinel.ui.components

import androidx.compose.animation.core.RepeatMode
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.tween
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.RowScope
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.CloudOff
import androidx.compose.material3.Button
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.alpha
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import io.veritas.sentinel.data.Verdict
import io.veritas.sentinel.ui.theme.Signals
import java.util.Locale

/** A content card: flat, tonal surface with a hairline border. */
@Composable
fun Panel(
    modifier: Modifier = Modifier,
    padding: PaddingValues = PaddingValues(18.dp),
    color: Color = MaterialTheme.colorScheme.surfaceContainer,
    onClick: (() -> Unit)? = null,
    content: @Composable ColumnScope.() -> Unit,
) {
    val border = androidx.compose.foundation.BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant)
    if (onClick == null) {
        Surface(modifier = modifier.fillMaxWidth(), shape = MaterialTheme.shapes.large, color = color, border = border) {
            Column(Modifier.padding(padding), content = content)
        }
    } else {
        val interaction = remember { androidx.compose.foundation.interaction.MutableInteractionSource() }
        Surface(
            onClick = onClick,
            modifier = modifier.fillMaxWidth().pressScale(interaction),
            shape = MaterialTheme.shapes.large,
            color = color,
            border = border,
            interactionSource = interaction,
        ) {
            Column(Modifier.padding(padding), content = content)
        }
    }
}

@Composable
fun SectionHeader(title: String, modifier: Modifier = Modifier, trailing: @Composable RowScope.() -> Unit = {}) {
    Row(
        modifier.fillMaxWidth().padding(top = 8.dp, bottom = 2.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Text(
            title.uppercase(Locale.ROOT),
            style = MaterialTheme.typography.labelSmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
            modifier = Modifier.weight(1f),
        )
        trailing()
    }
}

/** Small rounded label; `color` is the text/dot colour, the fill is derived from it. */
@Composable
fun Pill(text: String, color: Color, modifier: Modifier = Modifier, container: Color = color.copy(alpha = 0.14f)) {
    Text(
        text,
        modifier = modifier
            .clip(RoundedCornerShape(50))
            .background(container)
            .padding(horizontal = 10.dp, vertical = 4.dp),
        style = MaterialTheme.typography.labelMedium,
        color = color,
        maxLines = 1,
    )
}

@Composable
fun VerdictPill(verdict: Verdict, modifier: Modifier = Modifier, prefix: String? = null) {
    val signals = Signals.current
    Pill(
        text = if (prefix != null) "$prefix ${verdict.label}" else verdict.label,
        color = signals.of(verdict),
        container = signals.containerOf(verdict),
        modifier = modifier,
    )
}

@Composable
fun StatusDot(color: Color, pulsing: Boolean = false, size: Dp = 8.dp) {
    val alpha = if (pulsing) {
        val transition = rememberInfiniteTransition(label = "pulse")
        val a by transition.animateFloat(
            initialValue = 1f, targetValue = 0.25f,
            animationSpec = infiniteRepeatable(tween(900), RepeatMode.Reverse), label = "pulse",
        )
        a
    } else 1f
    Box(Modifier.size(size).alpha(alpha).clip(CircleShape).background(color))
}

/** One headline number with a label and an optional supporting line. */
@Composable
fun StatTile(
    label: String,
    value: String,
    modifier: Modifier = Modifier,
    supporting: String? = null,
    accent: Color = MaterialTheme.colorScheme.onSurface,
) {
    Surface(
        modifier = modifier,
        shape = MaterialTheme.shapes.medium,
        color = MaterialTheme.colorScheme.surfaceContainerHigh,
    ) {
        Column(Modifier.padding(horizontal = 14.dp, vertical = 12.dp)) {
            Text(label, style = MaterialTheme.typography.labelMedium, color = MaterialTheme.colorScheme.onSurfaceVariant, maxLines = 1)
            Spacer(Modifier.height(4.dp))
            Text(value, style = MaterialTheme.typography.headlineSmall, color = accent, maxLines = 1)
            if (supporting != null) {
                Text(
                    supporting,
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
            }
        }
    }
}

/** Horizontal bar for a 0..1 share, animated on change. */
/** Horizontal bar for a 0..1 share, growing in from empty. */
@Composable
fun Meter(
    fraction: Float,
    color: Color,
    modifier: Modifier = Modifier,
    height: Dp = 6.dp,
    marker: Float? = null,
) {
    val grow = remember { androidx.compose.animation.core.Animatable(0f) }
    LaunchedEffect(fraction) { grow.animateTo(fraction.coerceIn(0f, 1f), tween(800)) }
    val track = MaterialTheme.colorScheme.surfaceContainerHighest
    Box(modifier.fillMaxWidth().height(height).clip(RoundedCornerShape(50)).background(track)) {
        Box(Modifier.fillMaxWidth(grow.value).height(height).clip(RoundedCornerShape(50)).background(color))
        if (marker != null) {
            Row(Modifier.fillMaxWidth()) {
                Spacer(Modifier.weight(marker.coerceIn(0.001f, 0.999f)))
                Box(Modifier.width(2.dp).height(height).background(MaterialTheme.colorScheme.onSurface))
                Spacer(Modifier.weight(1f - marker.coerceIn(0.001f, 0.999f)))
            }
        }
    }
}

/** Label, bar and value on one line; used for feature importances and per-variant rates. */
@Composable
fun BarRow(label: String, fraction: Float, valueText: String, color: Color, modifier: Modifier = Modifier) {
    Column(modifier.fillMaxWidth().padding(vertical = 6.dp)) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Text(
                label,
                style = MaterialTheme.typography.bodyMedium,
                modifier = Modifier.weight(1f),
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
            )
            Text(valueText, style = MaterialTheme.typography.labelLarge, color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
        Spacer(Modifier.height(6.dp))
        Meter(fraction, color)
    }
}

@Composable
fun KeyValue(key: String, value: String, modifier: Modifier = Modifier, valueStyleMono: Boolean = false) {
    Row(modifier.fillMaxWidth().padding(vertical = 5.dp), verticalAlignment = Alignment.Top) {
        Text(
            key,
            style = MaterialTheme.typography.bodyMedium,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
            modifier = Modifier.width(128.dp),
        )
        Text(
            value,
            style = if (valueStyleMono) io.veritas.sentinel.ui.theme.Mono else MaterialTheme.typography.bodyMedium,
            modifier = Modifier.weight(1f),
        )
    }
}

/** The hosted demo sleeps when idle; say so once a load takes longer than a normal request. */
const val WAKING_HINT = "Waking up the server. After a quiet spell this takes up to a minute."

/** Shimmering placeholders, with what is loading said once above them. */
@Composable
fun LoadingState(message: String = "Loading…", modifier: Modifier = Modifier, slowHint: String? = WAKING_HINT) {
    Column(modifier.fillMaxWidth().padding(top = 8.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
        Text(
            message,
            style = MaterialTheme.typography.bodyMedium,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
            modifier = Modifier.padding(horizontal = 16.dp),
        )
        Skeleton(hint = slowHint)
    }
}

@Composable
fun ErrorState(
    message: String,
    onRetry: () -> Unit,
    modifier: Modifier = Modifier,
    onOpenSettings: (() -> Unit)? = null,
    icon: ImageVector = Icons.Outlined.CloudOff,
) {
    Column(
        modifier.fillMaxWidth().padding(horizontal = 24.dp, vertical = 48.dp),
        horizontalAlignment = Alignment.CenterHorizontally,
    ) {
        Box(
            Modifier.size(56.dp).clip(CircleShape).background(MaterialTheme.colorScheme.surfaceContainerHigh),
            contentAlignment = Alignment.Center,
        ) {
            Icon(icon, contentDescription = null, tint = MaterialTheme.colorScheme.onSurfaceVariant)
        }
        Spacer(Modifier.height(16.dp))
        Text("Something went wrong", style = MaterialTheme.typography.titleMedium)
        Spacer(Modifier.height(6.dp))
        Text(
            message,
            style = MaterialTheme.typography.bodyMedium,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
            textAlign = TextAlign.Center,
        )
        Spacer(Modifier.height(20.dp))
        Row(horizontalArrangement = Arrangement.spacedBy(12.dp)) {
            if (onOpenSettings != null) OutlinedButton(onClick = onOpenSettings) { Text("Settings") }
            Button(onClick = onRetry) { Text("Try again") }
        }
    }
}

@Composable
fun EmptyState(title: String, body: String, icon: ImageVector, modifier: Modifier = Modifier) {
    Column(
        modifier.fillMaxSize().padding(32.dp),
        horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.Center,
    ) {
        Box(
            Modifier
                .size(64.dp)
                .clip(CircleShape)
                .border(1.dp, MaterialTheme.colorScheme.outline, CircleShape),
            contentAlignment = Alignment.Center,
        ) {
            Icon(icon, contentDescription = null, tint = MaterialTheme.colorScheme.primary)
        }
        Spacer(Modifier.height(16.dp))
        Text(title, style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.SemiBold)
        Spacer(Modifier.height(6.dp))
        Text(
            body,
            style = MaterialTheme.typography.bodyMedium,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
            textAlign = TextAlign.Center,
        )
    }
}

/** Shown wherever results came from the offline stand-in instead of a real model. */
@Composable
fun StandInNotice(modifier: Modifier = Modifier) {
    val signals = Signals.current
    Surface(modifier.fillMaxWidth(), shape = MaterialTheme.shapes.medium, color = signals.warningContainer) {
        Text(
            "The AI agent here is the offline stand-in, because Ollama isn't running on the server. " +
                "Its verdicts show how the pipeline works; they are not real detections.",
            modifier = Modifier.padding(14.dp),
            style = MaterialTheme.typography.bodySmall,
            color = signals.warning,
        )
    }
}

fun pct(value: Double?, digits: Int = 0): String =
    if (value == null) "—" else String.format(Locale.US, "%.${digits}f%%", value * 100)

fun num(value: Double?, digits: Int = 2): String =
    if (value == null) "—" else String.format(Locale.US, "%.${digits}f", value)

/** `flow_iat_max` -> `Flow IAT max`. */
fun featureLabel(name: String): String {
    val words = name.split('_').filter { it.isNotBlank() }.map {
        when (it.lowercase()) {
            "iat" -> "IAT"; "pkt", "pkts" -> "packets"; "fwd" -> "fwd"; "bwd" -> "bwd"
            "len" -> "length"; "byts" -> "bytes"; "s" -> "/s"; "tot", "totlen" -> "total"
            "ent" -> "entropy"; "std" -> "std"; else -> it
        }
    }
    return words.joinToString(" ").replace(" /s", "/s").replaceFirstChar { it.uppercase() }
}

/** "2026-12-07T14:10:06.48+00:00" -> "14:10:06"; anything else is returned unchanged. */
fun clockTime(iso: String): String = Regex("T(\\d{2}:\\d{2}:\\d{2})").find(iso)?.groupValues?.get(1) ?: iso

/** "2026-09-24T08:37:35+00:00" -> "24 Sep 2026". */
fun shortDate(iso: String): String {
    val m = Regex("^(\\d{4})-(\\d{2})-(\\d{2})").find(iso) ?: return iso
    val months = listOf("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec")
    val (y, mo, d) = m.destructured
    return "${d.toInt()} ${months.getOrElse(mo.toInt() - 1) { mo }} $y"
}
