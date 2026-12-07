package io.veritas.sentinel.ui.screens

import androidx.compose.animation.AnimatedVisibility
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.Cloud
import androidx.compose.material.icons.outlined.ExpandLess
import androidx.compose.material.icons.outlined.ExpandMore
import androidx.compose.material.icons.outlined.Visibility
import androidx.compose.material.icons.outlined.VisibilityOff
import androidx.compose.material3.AssistChip
import androidx.compose.material3.Button
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import io.veritas.sentinel.ui.components.reveal
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import io.veritas.sentinel.BuildConfigInfo
import io.veritas.sentinel.data.SettingsStore
import io.veritas.sentinel.ui.Load
import io.veritas.sentinel.ui.SettingsViewModel
import io.veritas.sentinel.ui.components.Panel
import io.veritas.sentinel.ui.components.SectionHeader
import io.veritas.sentinel.ui.components.StatusDot
import io.veritas.sentinel.ui.components.WAKING_HINT
import io.veritas.sentinel.ui.theme.Mono
import io.veritas.sentinel.ui.theme.Signals

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun SettingsScreen(vm: SettingsViewModel, contentPadding: PaddingValues, onSaved: () -> Unit) {
    var hosted by rememberSaveable { mutableStateOf(vm.usingHosted) }
    var advanced by rememberSaveable { mutableStateOf(!vm.usingHosted) }
    var url by rememberSaveable { mutableStateOf(if (vm.usingHosted) "" else vm.url) }
    var key by rememberSaveable { mutableStateOf(vm.key) }
    var showKey by rememberSaveable { mutableStateOf(false) }
    val test by vm.test.collectAsStateWithLifecycle()
    val signals = Signals.current

    LaunchedEffect(Unit) { vm.check() }
    var k = 0 // stagger order: children compose top to bottom

    Column(
        Modifier
            .verticalScroll(rememberScrollState())
            .padding(top = contentPadding.calculateTopPadding(), bottom = contentPadding.calculateBottomPadding() + 24.dp)
            .padding(horizontal = 16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        SectionHeader("Connection", Modifier.reveal(k++))
        Panel(Modifier.reveal(k++)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Icon(Icons.Outlined.Cloud, contentDescription = null, tint = MaterialTheme.colorScheme.primary)
                Spacer(Modifier.width(12.dp))
                Column(Modifier.weight(1f)) {
                    Text(
                        if (hosted) "Veritas cloud" else "Your own server",
                        style = MaterialTheme.typography.titleMedium,
                    )
                    Text(
                        if (hosted) SettingsStore.DEFAULT_URL.removePrefix("https://") else vm.url,
                        style = Mono,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
            }
            Spacer(Modifier.height(14.dp))
            when (val t = test) {
                Load.Idle, Load.Loading -> Row(verticalAlignment = Alignment.CenterVertically) {
                    CircularProgressIndicator(Modifier.size(16.dp), strokeWidth = 2.dp)
                    Spacer(Modifier.width(10.dp))
                    Text("Checking… $WAKING_HINT", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                }
                is Load.Ready -> Row(verticalAlignment = Alignment.CenterVertically) {
                    StatusDot(signals.success)
                    Spacer(Modifier.width(10.dp))
                    Text(
                        "Connected" + if (t.value.publicDemo) " · no sign-in needed" else "",
                        style = MaterialTheme.typography.bodyMedium,
                        modifier = Modifier.weight(1f),
                    )
                    TextButton(onClick = onSaved) { Text("Done") }
                }
                is Load.Failed -> Column {
                    Row(verticalAlignment = Alignment.Top) {
                        StatusDot(signals.danger)
                        Spacer(Modifier.width(10.dp))
                        Text(t.message, style = MaterialTheme.typography.bodyMedium, color = signals.danger)
                    }
                    Spacer(Modifier.height(8.dp))
                    OutlinedButton(onClick = vm::check) { Text("Try again") }
                }
            }
        }

        Row(
            Modifier.fillMaxWidth().clickable { advanced = !advanced }.padding(vertical = 4.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            SectionHeader("Advanced", Modifier.weight(1f))
            Icon(
                if (advanced) Icons.Outlined.ExpandLess else Icons.Outlined.ExpandMore,
                contentDescription = if (advanced) "Hide advanced" else "Show advanced",
                tint = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
        AnimatedVisibility(advanced) {
            Panel(Modifier.reveal(k++)) {
                Text(
                    "Only needed to use your own Veritas server, for example one running the real AI model on your PC.",
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                Spacer(Modifier.height(14.dp))
                OutlinedTextField(
                    value = url,
                    onValueChange = { url = it.trim() },
                    label = { Text("Server address") },
                    placeholder = { Text("192.168.1.20:8000") },
                    singleLine = true,
                    textStyle = Mono,
                    keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Uri),
                    modifier = Modifier.fillMaxWidth(),
                )
                Spacer(Modifier.height(8.dp))
                FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    AssistChip(onClick = { url = SettingsStore.EMULATOR_URL }, label = { Text("Emulator") })
                }
                Spacer(Modifier.height(8.dp))
                OutlinedTextField(
                    value = key,
                    onValueChange = { key = it.trim() },
                    label = { Text("API key") },
                    supportingText = { Text("Only for admin features such as scanning.") },
                    singleLine = true,
                    visualTransformation = if (showKey) VisualTransformation.None else PasswordVisualTransformation(),
                    trailingIcon = {
                        IconButton(onClick = { showKey = !showKey }) {
                            Icon(
                                if (showKey) Icons.Outlined.VisibilityOff else Icons.Outlined.Visibility,
                                contentDescription = if (showKey) "Hide key" else "Show key",
                            )
                        }
                    },
                    modifier = Modifier.fillMaxWidth(),
                )
                Spacer(Modifier.height(12.dp))
                Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                    if (!hosted) {
                        OutlinedButton(
                            onClick = { vm.useHosted(); hosted = true; url = ""; key = "" },
                            modifier = Modifier.weight(1f).height(48.dp),
                        ) { Text("Use Veritas cloud") }
                    }
                    Button(
                        onClick = { vm.saveAndTest(url, key); hosted = vm.usingHosted },
                        enabled = url.isNotBlank() && test !is Load.Loading,
                        modifier = Modifier.weight(1f).height(48.dp),
                    ) { Text("Connect") }
                }
            }
        }

        SectionHeader("About", Modifier.reveal(k++))
        Panel(Modifier.reveal(k++)) {
            Text("Veritas ${BuildConfigInfo.VERSION}", style = MaterialTheme.typography.titleMedium)
            Spacer(Modifier.height(4.dp))
            Text(
                "Explainable AI defense for encrypted QUIC traffic, with a provenance verifier anchored in a measured " +
                    "digital twin. The cloud demo runs the offline stand-in agent; connect your own server with " +
                    "Ollama for the real model. Lab networks only.",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
    }
}
