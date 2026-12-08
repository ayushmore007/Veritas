package io.veritas.sentinel.ui.screens

import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.expandVertically
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.shrinkVertically
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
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
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.ContentCopy
import androidx.compose.material.icons.outlined.Language
import androidx.compose.material3.Button
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.key
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.platform.LocalFocusManager
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import io.veritas.sentinel.data.FixGuide
import io.veritas.sentinel.data.SiteCheck
import io.veritas.sentinel.data.SiteReport
import io.veritas.sentinel.ui.Load
import io.veritas.sentinel.ui.ScanViewModel
import io.veritas.sentinel.ui.components.EmptyState
import io.veritas.sentinel.ui.components.ErrorState
import io.veritas.sentinel.ui.components.Panel
import io.veritas.sentinel.ui.components.Pill
import io.veritas.sentinel.ui.components.Ring
import io.veritas.sentinel.ui.components.Skeleton
import io.veritas.sentinel.ui.components.WAKING_HINT
import io.veritas.sentinel.ui.components.reveal
import io.veritas.sentinel.ui.theme.Mono
import io.veritas.sentinel.ui.theme.Signals

@Composable
fun ScanScreen(vm: ScanViewModel, contentPadding: PaddingValues) {
    val state by vm.state.collectAsStateWithLifecycle()
    val before by vm.before.collectAsStateWithLifecycle()
    var target by rememberSaveable { mutableStateOf("") }
    var consent by rememberSaveable { mutableStateOf(false) }
    val focus = LocalFocusManager.current
    val canScan = target.isNotBlank() && consent && state !is Load.Loading

    Column(
        Modifier
            .verticalScroll(rememberScrollState())
            .padding(top = contentPadding.calculateTopPadding(), bottom = contentPadding.calculateBottomPadding())
            .padding(horizontal = 16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        Panel(Modifier.reveal(0)) {
            Text("Check any website", style = MaterialTheme.typography.titleLarge)
            Text(
                "HTTPS, security headers, exposed secret files and more, with step-by-step fixes.",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            Spacer(Modifier.height(14.dp))
            OutlinedTextField(
                value = target,
                onValueChange = { target = it.trim() },
                label = { Text("Website address") },
                placeholder = { Text("example.com") },
                singleLine = true,
                textStyle = Mono,
                leadingIcon = { Icon(Icons.Outlined.Language, contentDescription = null) },
                keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Uri, imeAction = ImeAction.Go),
                keyboardActions = KeyboardActions(onGo = { if (canScan) { focus.clearFocus(); vm.scan(target) } }),
                modifier = Modifier.fillMaxWidth(),
            )
            Row(Modifier.fillMaxWidth().padding(vertical = 8.dp), verticalAlignment = Alignment.CenterVertically) {
                Column(Modifier.weight(1f).padding(end = 12.dp)) {
                    Text("I own this site or may test it", style = MaterialTheme.typography.bodyMedium)
                    Text("A gentle scan: a few normal requests.", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                }
                Switch(checked = consent, onCheckedChange = { consent = it })
            }
            Button(
                onClick = { focus.clearFocus(); vm.scan(target) },
                enabled = canScan,
                modifier = Modifier.fillMaxWidth().height(52.dp),
                shape = MaterialTheme.shapes.medium,
            ) {
                if (state is Load.Loading) {
                    CircularProgressIndicator(Modifier.size(20.dp), strokeWidth = 2.dp, color = MaterialTheme.colorScheme.onPrimary)
                    Spacer(Modifier.width(10.dp))
                    Text("Scanning…")
                } else {
                    Text("Scan website")
                }
            }
        }

        when (val s = state) {
            Load.Idle -> EmptyState(
                "Find what to fix",
                "Type a site you own and tap Scan. Each problem comes with numbered steps for your platform.",
                Icons.Outlined.Language,
                Modifier.reveal(1).height(220.dp),
            )
            Load.Loading -> Skeleton(hint = "Checking DNS, HTTPS, headers and exposed files. About 10 seconds. $WAKING_HINT")
            is Load.Failed -> ErrorState(s.message, { vm.scan(target) })
            is Load.Ready -> key(s.value.timestamp) { ReportView(s.value, before) { vm.scan(s.value.host, rescan = true) } }
        }
    }
}

@Composable
private fun ReportView(r: SiteReport, before: Int?, onRescan: () -> Unit) {
    val signals = Signals.current
    val color = when {
        r.score >= 80 -> signals.success
        r.score >= 50 -> signals.warning
        else -> signals.danger
    }
    val order = mapOf("failed" to 0, "warning" to 1, "info" to 2)
    val checks = r.checks.sortedBy { order[it.status] ?: 3 }
    val toFix = checks.count { it.needsFix }
    var open by rememberSaveable { mutableStateOf(checks.firstOrNull { it.needsFix }?.id) }
    if (r.incomplete) {
        Panel(Modifier.reveal(0)) {
            Text("Could not finish the scan", style = MaterialTheme.typography.titleLarge)
            Spacer(Modifier.height(6.dp))
            Text(
                if (r.blockedBy.isNotEmpty())
                    "${r.blockedBy} bot protection answered instead of ${r.host}, so its security headers could not be checked and there is no score. If you own this site, allow the Veritas-Scanner user agent through your bot protection, then scan again."
                else
                    "${r.host} did not answer some checks in time, so there is no score. Sites on free hosting sleep when idle: open the site in your browser, wait until it loads, then scan again.",
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            Spacer(Modifier.height(12.dp))
            Button(onClick = onRescan, modifier = Modifier.fillMaxWidth()) { Text("↻  Scan again") }
        }
        return
    }
    Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
        Panel(Modifier.reveal(0)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Ring(r.score / 100f, color, size = 96.dp, stroke = 9.dp) {
                    Column(horizontalAlignment = Alignment.CenterHorizontally) {
                        io.veritas.sentinel.ui.components.CountUp(r.score, MaterialTheme.typography.headlineSmall, color = color)
                        Text("of 100", style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                    }
                }
                Spacer(Modifier.width(16.dp))
                Column(Modifier.weight(1f)) {
                    Text(r.host, style = Mono)
                    Spacer(Modifier.height(4.dp))
                    Text(
                        if (toFix > 0) "$toFix thing${if (toFix > 1) "s" else ""} to fix" else "Nothing to fix",
                        style = MaterialTheme.typography.titleMedium,
                    )
                    if (before != null && before != r.score) {
                        Text(
                            "Score $before → ${r.score} ${if (r.score > before) "▲" else "▼"}",
                            style = MaterialTheme.typography.labelLarge,
                            color = if (r.score > before) signals.success else signals.danger,
                        )
                    }
                }
            }
            Spacer(Modifier.height(12.dp))
            OutlinedButton(onClick = onRescan, modifier = Modifier.fillMaxWidth()) { Text("↻  Re-scan after fixing") }
        }
        checks.forEachIndexed { i, c ->
            CheckCard(c, open == c.id, Modifier.reveal(1 + i)) { open = if (open == c.id) null else c.id }
        }
        Text(
            "To check your site's traffic too, use the Owner check on the Veritas website.",
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
            modifier = Modifier.reveal(2 + checks.size),
        )
    }
}

@Composable
private fun CheckCard(c: SiteCheck, open: Boolean, modifier: Modifier, onToggle: () -> Unit) {
    val signals = Signals.current
    val (label, color) = when (c.status) {
        "failed" -> "Needs fixing" to signals.danger
        "warning" -> "Should fix" to signals.warning
        "passed", "defended" -> "Passed" to signals.success
        else -> "Info" to signals.neutral
    }
    Panel(modifier, padding = PaddingValues(16.dp), onClick = if (c.needsFix) onToggle else null) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Pill(label, color)
            Spacer(Modifier.width(10.dp))
            Text(c.name, style = MaterialTheme.typography.titleSmall, modifier = Modifier.weight(1f))
        }
        Spacer(Modifier.height(6.dp))
        Text(c.observed, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        if (c.needsFix) {
            Spacer(Modifier.height(8.dp))
            Text(if (open) "Hide steps ▲" else "How to fix ▼", style = MaterialTheme.typography.labelLarge, color = MaterialTheme.colorScheme.primary)
        }
        AnimatedVisibility(open && c.guide != null, enter = expandVertically() + fadeIn(), exit = shrinkVertically() + fadeOut()) {
            c.guide?.let { GuideView(it) }
        }
    }
}

@Composable
private fun GuideView(g: FixGuide) {
    var platform by rememberSaveable { mutableStateOf(g.platforms.firstOrNull()?.first) }
    val steps = g.platforms.firstOrNull { it.first == platform }?.second.orEmpty()
    Column(Modifier.padding(top = 12.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
        Text("Why this matters: ${g.why}", style = MaterialTheme.typography.bodyMedium)
        g.note?.let { Text(it, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.primary) }
        Text("Where is your site hosted, or what is it built with?", style = MaterialTheme.typography.labelLarge)
        Row(Modifier.horizontalScroll(rememberScrollState()), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            g.platforms.forEach { (name, _) ->
                FilterChip(selected = platform == name, onClick = { platform = name }, label = { Text(name) })
            }
        }
        steps.forEachIndexed { i, s ->
            Row(verticalAlignment = Alignment.Top) {
                Box(
                    Modifier.size(26.dp).clip(CircleShape).background(MaterialTheme.colorScheme.primary),
                    contentAlignment = Alignment.Center,
                ) { Text("${i + 1}", style = MaterialTheme.typography.labelMedium, color = MaterialTheme.colorScheme.onPrimary) }
                Spacer(Modifier.width(10.dp))
                Column(Modifier.weight(1f)) {
                    Text(s.text.replace("`", ""), style = MaterialTheme.typography.bodyMedium)
                    s.code?.let { CodeBlock(it) }
                }
            }
        }
    }
}

@Composable
private fun CodeBlock(code: String) {
    val clipboard = LocalClipboardManager.current
    var copied by rememberSaveable(code) { mutableStateOf(false) }
    Surface(
        modifier = Modifier.fillMaxWidth().padding(top = 6.dp),
        shape = MaterialTheme.shapes.small,
        color = Color(0xFF142A20),
    ) {
        Row(verticalAlignment = Alignment.Top) {
            Text(
                code,
                style = Mono,
                color = Color(0xFFEAF1EA),
                modifier = Modifier.weight(1f).horizontalScroll(rememberScrollState()).padding(12.dp),
            )
            IconButton(onClick = { clipboard.setText(AnnotatedString(code)); copied = true }) {
                if (copied) Text("✓", color = Color(0xFFB4D3BD))
                else Icon(Icons.Outlined.ContentCopy, contentDescription = "Copy", tint = Color(0xFFEAF1EA))
            }
        }
    }
}
