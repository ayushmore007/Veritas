package io.veritas.sentinel

import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.BackHandler
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.compose.animation.AnimatedContent
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.togetherWith
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.width
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.outlined.ArrowBack
import androidx.compose.material.icons.outlined.Dashboard
import androidx.compose.material.icons.automirrored.outlined.ManageSearch
import androidx.compose.material.icons.outlined.Refresh
import androidx.compose.material.icons.outlined.Security
import androidx.compose.material.icons.outlined.Sensors
import androidx.compose.material.icons.outlined.Settings
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.NavigationBarItemDefaults
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import androidx.lifecycle.viewmodel.compose.viewModel
import io.veritas.sentinel.data.SettingsStore
import io.veritas.sentinel.data.VeritasApi
import io.veritas.sentinel.ui.ArenaViewModel
import io.veritas.sentinel.ui.InspectViewModel
import io.veritas.sentinel.ui.MonitorViewModel
import io.veritas.sentinel.ui.OverviewViewModel
import io.veritas.sentinel.ui.SettingsViewModel
import io.veritas.sentinel.ui.screens.ArenaScreen
import io.veritas.sentinel.ui.screens.InspectScreen
import io.veritas.sentinel.ui.screens.MonitorScreen
import io.veritas.sentinel.ui.screens.OverviewScreen
import io.veritas.sentinel.ui.screens.SettingsScreen
import io.veritas.sentinel.ui.theme.VeritasTheme

object BuildConfigInfo {
    const val VERSION = "2.1.0"
}

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        enableEdgeToEdge()
        super.onCreate(savedInstanceState)
        setContent { VeritasTheme { VeritasApp() } }
    }
}

private enum class Tab(val title: String, val label: String, val icon: ImageVector) {
    OVERVIEW("Veritas", "Overview", Icons.Outlined.Dashboard),
    MONITOR("Live monitor", "Monitor", Icons.Outlined.Sensors),
    ARENA("Red-team arena", "Arena", Icons.Outlined.Security),
    INSPECT("Inspect a flow", "Inspect", Icons.AutoMirrored.Outlined.ManageSearch),
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun VeritasApp() {
    val context = LocalContext.current.applicationContext
    val settings = remember { SettingsStore(context) }
    val api = remember { VeritasApi(settings) }

    val overview = viewModel { OverviewViewModel(api) }
    val monitor = viewModel { MonitorViewModel(api) }
    val arena = viewModel { ArenaViewModel(api) }
    val inspect = viewModel { InspectViewModel(api) }
    val settingsVm = viewModel { SettingsViewModel(api, settings) }

    var tab by rememberSaveable { mutableStateOf(Tab.OVERVIEW) }
    var showSettings by rememberSaveable { mutableStateOf(false) }
    var requestedFlow by rememberSaveable { mutableStateOf<String?>(null) }

    BackHandler(enabled = showSettings || tab != Tab.OVERVIEW) {
        if (showSettings) showSettings = false else tab = Tab.OVERVIEW
    }

    val openFlow: (String) -> Unit = { id ->
        requestedFlow = id
        tab = Tab.INSPECT
    }

    Scaffold(
        topBar = {
            TopAppBar(
                title = { Text(if (showSettings) "Settings" else tab.title) },
                navigationIcon = {
                    if (showSettings) {
                        IconButton(onClick = { showSettings = false }) {
                            Icon(Icons.AutoMirrored.Outlined.ArrowBack, contentDescription = "Back")
                        }
                    }
                },
                actions = {
                    if (!showSettings) {
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            if (tab == Tab.OVERVIEW) {
                                IconButton(onClick = overview::refresh) {
                                    Icon(Icons.Outlined.Refresh, contentDescription = "Refresh")
                                }
                            }
                            IconButton(onClick = { showSettings = true }) {
                                Icon(Icons.Outlined.Settings, contentDescription = "Settings")
                            }
                        }
                    }
                },
                colors = TopAppBarDefaults.topAppBarColors(containerColor = MaterialTheme.colorScheme.background),
            )
        },
        bottomBar = {
            if (!showSettings) {
                NavigationBar(containerColor = MaterialTheme.colorScheme.surfaceContainerLow, tonalElevation = 0.dp) {
                    Tab.entries.forEach { t ->
                        NavigationBarItem(
                            selected = tab == t,
                            onClick = { tab = t },
                            icon = { Icon(t.icon, contentDescription = null) },
                            label = { Text(t.label) },
                            colors = NavigationBarItemDefaults.colors(
                                indicatorColor = MaterialTheme.colorScheme.primaryContainer,
                                selectedIconColor = MaterialTheme.colorScheme.onPrimaryContainer,
                            ),
                        )
                    }
                }
            }
        },
        containerColor = MaterialTheme.colorScheme.background,
    ) { padding ->
        val inner = PaddingValues(top = padding.calculateTopPadding(), bottom = padding.calculateBottomPadding())
        AnimatedContent(
            targetState = if (showSettings) null else tab,
            transitionSpec = { fadeIn() togetherWith fadeOut() },
            label = "screen",
            modifier = Modifier.fillMaxSize(),
        ) { target ->
            Box(Modifier.fillMaxSize()) {
                when (target) {
                    null -> SettingsScreen(settingsVm, inner) {
                        showSettings = false
                        overview.refresh()
                    }
                    Tab.OVERVIEW -> OverviewScreen(overview, inner) { showSettings = true }
                    Tab.MONITOR -> MonitorScreen(monitor, inner, openFlow)
                    Tab.ARENA -> ArenaScreen(arena, inner, openFlow)
                    Tab.INSPECT -> InspectScreen(inspect, inner, requestedFlow)
                }
            }
        }
    }
}
