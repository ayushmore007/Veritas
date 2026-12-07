package io.veritas.sentinel

import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.BackHandler
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.compose.animation.AnimatedContent
import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.ContentTransform
import androidx.compose.animation.core.Spring
import androidx.compose.animation.core.animateDpAsState
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.core.spring
import androidx.compose.animation.core.tween
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.scaleIn
import androidx.compose.animation.scaleOut
import androidx.compose.animation.slideInHorizontally
import androidx.compose.animation.slideInVertically
import androidx.compose.animation.slideOutHorizontally
import androidx.compose.animation.slideOutVertically
import androidx.compose.animation.togetherWith
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.offset
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.outlined.ArrowBack
import androidx.compose.material.icons.automirrored.outlined.ManageSearch
import androidx.compose.material.icons.outlined.Dashboard
import androidx.compose.material.icons.outlined.Language
import androidx.compose.material.icons.outlined.Refresh
import androidx.compose.material.icons.outlined.Security
import androidx.compose.material.icons.outlined.Sensors
import androidx.compose.material.icons.outlined.Settings
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LargeTopAppBar
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.material3.rememberTopAppBarState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.key
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.input.nestedscroll.nestedScroll
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.IntOffset
import androidx.compose.ui.unit.dp
import androidx.lifecycle.viewmodel.compose.viewModel
import io.veritas.sentinel.data.SettingsStore
import io.veritas.sentinel.data.VeritasApi
import io.veritas.sentinel.ui.ArenaViewModel
import io.veritas.sentinel.ui.InspectViewModel
import io.veritas.sentinel.ui.MonitorViewModel
import io.veritas.sentinel.ui.OverviewViewModel
import io.veritas.sentinel.ui.ScanViewModel
import io.veritas.sentinel.ui.SettingsViewModel
import io.veritas.sentinel.ui.components.pressScale
import io.veritas.sentinel.ui.screens.ArenaScreen
import io.veritas.sentinel.ui.screens.InspectScreen
import io.veritas.sentinel.ui.screens.MonitorScreen
import io.veritas.sentinel.ui.screens.OverviewScreen
import io.veritas.sentinel.ui.screens.ScanScreen
import io.veritas.sentinel.ui.screens.SettingsScreen
import io.veritas.sentinel.ui.theme.VeritasTheme

object BuildConfigInfo {
    const val VERSION = "3.1.0"
}

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        enableEdgeToEdge()
        super.onCreate(savedInstanceState)
        setContent { VeritasTheme { VeritasApp() } }
    }
}

private enum class Tab(val title: String, val label: String, val icon: ImageVector) {
    SCAN("Scan a website", "Scan", Icons.Outlined.Language),
    OVERVIEW("Veritas", "Overview", Icons.Outlined.Dashboard),
    MONITOR("Live monitor", "Monitor", Icons.Outlined.Sensors),
    ARENA("Red-team arena", "Arena", Icons.Outlined.Security),
    INSPECT("Inspect a flow", "Inspect", Icons.AutoMirrored.Outlined.ManageSearch),
}

/** Settings sits "after" the last tab, so opening it slides in from the right like moving forward. */
private const val SETTINGS = 99

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun VeritasApp() {
    val context = LocalContext.current.applicationContext
    val settings = remember { SettingsStore(context) }
    val api = remember { VeritasApi(settings) }

    val scan = viewModel { ScanViewModel(api) }
    val overview = viewModel { OverviewViewModel(api) }
    val monitor = viewModel { MonitorViewModel(api) }
    val arena = viewModel { ArenaViewModel(api) }
    val inspect = viewModel { InspectViewModel(api) }
    val settingsVm = viewModel { SettingsViewModel(api, settings) }

    var tab by rememberSaveable { mutableStateOf(Tab.SCAN) }
    var showSettings by rememberSaveable { mutableStateOf(false) }
    var requestedFlow by rememberSaveable { mutableStateOf<String?>(null) }

    BackHandler(enabled = showSettings || tab != Tab.SCAN) {
        if (showSettings) showSettings = false else tab = Tab.SCAN
    }

    val openFlow: (String) -> Unit = { id ->
        requestedFlow = id
        tab = Tab.INSPECT
    }
    val screen = if (showSettings) SETTINGS else tab.ordinal

    Box(Modifier.fillMaxSize().background(MaterialTheme.colorScheme.background)) {
        AnimatedContent(
            targetState = screen,
            transitionSpec = { slideBetween(initialState, targetState) },
            label = "screen",
            modifier = Modifier.fillMaxSize(),
        ) { target ->
            // Each screen gets its own collapsing header, so its collapse state follows its own scroll.
            key(target) {
                val scroll = TopAppBarDefaults.exitUntilCollapsedScrollBehavior(rememberTopAppBarState())
                Scaffold(
                    modifier = Modifier.nestedScroll(scroll.nestedScrollConnection),
                    containerColor = MaterialTheme.colorScheme.background,
                    topBar = {
                        LargeTopAppBar(
                            title = {
                                Text(
                                    if (target == SETTINGS) "Settings" else Tab.entries[target].title,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis,
                                )
                            },
                            navigationIcon = {
                                if (target == SETTINGS) {
                                    IconButton(onClick = { showSettings = false }) {
                                        Icon(Icons.AutoMirrored.Outlined.ArrowBack, contentDescription = "Back")
                                    }
                                }
                            },
                            actions = {
                                if (target != SETTINGS) {
                                    if (target == Tab.OVERVIEW.ordinal) {
                                        IconButton(onClick = overview::refresh) { Icon(Icons.Outlined.Refresh, contentDescription = "Refresh") }
                                    }
                                    IconButton(onClick = { showSettings = true }) { Icon(Icons.Outlined.Settings, contentDescription = "Settings") }
                                }
                            },
                            colors = TopAppBarDefaults.largeTopAppBarColors(
                                containerColor = MaterialTheme.colorScheme.background,
                                scrolledContainerColor = MaterialTheme.colorScheme.surfaceContainerHigh,
                            ),
                            scrollBehavior = scroll,
                        )
                    },
                ) { padding ->
                    // Room at the bottom for the floating tab bar.
                    val inner = PaddingValues(top = padding.calculateTopPadding(), bottom = if (target == SETTINGS) 24.dp else 104.dp)
                    when (target) {
                        SETTINGS -> SettingsScreen(settingsVm, inner) {
                            showSettings = false
                            overview.refresh()
                        }
                        Tab.SCAN.ordinal -> ScanScreen(scan, inner)
                        Tab.OVERVIEW.ordinal -> OverviewScreen(overview, inner) { showSettings = true }
                        Tab.MONITOR.ordinal -> MonitorScreen(monitor, inner, openFlow)
                        Tab.ARENA.ordinal -> ArenaScreen(arena, inner, openFlow)
                        else -> InspectScreen(inspect, inner, requestedFlow)
                    }
                }
            }
        }

        AnimatedVisibility(
            visible = !showSettings,
            enter = slideInVertically { it } + fadeIn(),
            exit = slideOutVertically { it } + fadeOut(),
            modifier = Modifier.align(Alignment.BottomCenter),
        ) {
            TabBar(tab) { tab = it }
        }
    }
}

/** Slide toward the side being navigated to, with a little depth from scale and fade. */
private fun slideBetween(from: Int, to: Int): ContentTransform {
    val forward = to > from
    val spec = spring<IntOffset>(dampingRatio = 0.9f, stiffness = Spring.StiffnessMediumLow)
    return (slideInHorizontally(spec) { w -> if (forward) w / 4 else -w / 4 } + fadeIn(tween(260)) + scaleIn(initialScale = 0.98f))
        .togetherWith(slideOutHorizontally(spec) { w -> if (forward) -w / 6 else w / 6 } + fadeOut(tween(180)) + scaleOut(targetScale = 0.98f))
}

/** Floating tab bar: a pill slides under the chosen tab and its icon springs up. */
@Composable
private fun TabBar(selected: Tab, onSelect: (Tab) -> Unit) {
    Surface(
        modifier = Modifier
            .navigationBarsPadding()
            .padding(horizontal = 16.dp, vertical = 12.dp)
            .fillMaxWidth()
            .height(68.dp),
        shape = RoundedCornerShape(28.dp),
        color = MaterialTheme.colorScheme.surfaceContainerLow,
        shadowElevation = 10.dp,
        border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant),
    ) {
        BoxWithConstraints(Modifier.fillMaxSize().padding(6.dp)) {
            val slot = maxWidth / Tab.entries.size
            val x by animateDpAsState(
                slot * selected.ordinal,
                spring(dampingRatio = 0.72f, stiffness = Spring.StiffnessMediumLow),
                label = "pill",
            )
            Box(
                Modifier
                    .offset(x = x)
                    .width(slot)
                    .fillMaxHeight()
                    .clip(RoundedCornerShape(22.dp))
                    .background(MaterialTheme.colorScheme.primary),
            )
            Row(Modifier.fillMaxSize()) {
                Tab.entries.forEach { t ->
                    val on = t == selected
                    val interaction = remember { MutableInteractionSource() }
                    val lift by animateFloatAsState(
                        if (on) 1f else 0f,
                        spring(dampingRatio = Spring.DampingRatioMediumBouncy, stiffness = Spring.StiffnessMedium),
                        label = "lift",
                    )
                    val tint = if (on) MaterialTheme.colorScheme.onPrimary else MaterialTheme.colorScheme.onSurfaceVariant
                    Column(
                        Modifier
                            .weight(1f)
                            .fillMaxHeight()
                            .clip(RoundedCornerShape(22.dp))
                            .pressScale(interaction, 0.9f)
                            .clickable(interactionSource = interaction, indication = null) { onSelect(t) },
                        horizontalAlignment = Alignment.CenterHorizontally,
                        verticalArrangement = Arrangement.Center,
                    ) {
                        Icon(
                            t.icon,
                            contentDescription = t.label,
                            tint = tint,
                            modifier = Modifier.graphicsLayer {
                                val s = 1f + 0.12f * lift
                                scaleX = s
                                scaleY = s
                                translationY = -2.dp.toPx() * lift
                            },
                        )
                        Text(t.label, style = MaterialTheme.typography.labelSmall, color = tint, maxLines = 1)
                    }
                }
            }
        }
    }
}
