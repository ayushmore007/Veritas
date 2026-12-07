package io.veritas.sentinel.ui.screens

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
import androidx.compose.material.icons.outlined.Visibility
import androidx.compose.material.icons.outlined.VisibilityOff
import androidx.compose.material3.AssistChip
import androidx.compose.material3.Button
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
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
import io.veritas.sentinel.ui.theme.Mono
import io.veritas.sentinel.ui.theme.Signals

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun SettingsScreen(vm: SettingsViewModel, contentPadding: PaddingValues, onSaved: () -> Unit) {
    var url by rememberSaveable { mutableStateOf(vm.url) }
    var key by rememberSaveable { mutableStateOf(vm.key) }
    var showKey by rememberSaveable { mutableStateOf(false) }
    val test by vm.test.collectAsStateWithLifecycle()
    val signals = Signals.current

    Column(
        Modifier
            .verticalScroll(rememberScrollState())
            .padding(top = contentPadding.calculateTopPadding(), bottom = contentPadding.calculateBottomPadding() + 24.dp)
            .padding(horizontal = 16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        SectionHeader("Server")
        Panel {
            Text(
                "The Veritas server runs on your PC. Your phone must be on the same Wi-Fi.",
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
                AssistChip(onClick = { url = SettingsStore.DEFAULT_URL }, label = { Text("This PC") })
                AssistChip(onClick = { url = SettingsStore.EMULATOR_URL }, label = { Text("Emulator") })
            }
            Spacer(Modifier.height(8.dp))
            OutlinedTextField(
                value = key,
                onValueChange = { key = it.trim() },
                label = { Text("API key (optional)") },
                supportingText = { Text("Needed when the server was started with VERITAS_API_KEY.") },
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
            Button(
                onClick = { vm.saveAndTest(url, key) },
                enabled = url.isNotBlank() && test !is Load.Loading,
                modifier = Modifier.fillMaxWidth().height(50.dp),
                shape = MaterialTheme.shapes.medium,
            ) {
                if (test is Load.Loading) {
                    CircularProgressIndicator(Modifier.size(18.dp), strokeWidth = 2.dp, color = MaterialTheme.colorScheme.onPrimary)
                    Spacer(Modifier.width(10.dp))
                }
                Text("Save and test connection")
            }
            when (val t = test) {
                is Load.Ready -> {
                    Spacer(Modifier.height(12.dp))
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        StatusDot(signals.success)
                        Spacer(Modifier.width(8.dp))
                        Text("Connected to ${t.value.engine}", style = MaterialTheme.typography.bodyMedium, modifier = Modifier.weight(1f))
                        androidx.compose.material3.TextButton(onClick = onSaved) { Text("Done") }
                    }
                }
                is Load.Failed -> {
                    Spacer(Modifier.height(12.dp))
                    Row(verticalAlignment = Alignment.Top) {
                        StatusDot(signals.danger, size = 8.dp)
                        Spacer(Modifier.width(8.dp))
                        Text(t.message, style = MaterialTheme.typography.bodyMedium, color = signals.danger)
                    }
                }
                else -> Unit
            }
        }

        SectionHeader("Starting the server")
        Panel {
            Text("On the PC, in the Veritas folder:", style = MaterialTheme.typography.bodyMedium)
            Spacer(Modifier.height(8.dp))
            Text("veritas-api --host 0.0.0.0 --port 8000", style = Mono)
            Spacer(Modifier.height(8.dp))
            Text(
                "Listening beyond the PC itself requires an API key: set VERITAS_API_KEY first and paste the same key above. " +
                    "Start Ollama on the PC to use the real AI agent instead of the offline stand-in.",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }

        SectionHeader("About")
        Panel {
            Text("Veritas ${BuildConfigInfo.VERSION}", style = MaterialTheme.typography.titleMedium)
            Spacer(Modifier.height(4.dp))
            Text(
                "Explainable AI defense for encrypted QUIC traffic, with a provenance verifier anchored in a measured digital twin. " +
                    "For lab networks you own or are authorised to test.",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
    }
}
