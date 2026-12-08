package io.veritas.sentinel.data

import org.json.JSONArray
import org.json.JSONObject

// Parsers for the JSON the backend returns. Every field is read defensively: a missing or null
// value becomes a neutral default instead of a crash, because the server is a research engine whose
// responses grow fields over time.

private fun JSONObject.str(key: String): String? =
    if (isNull(key)) null else optString(key).ifBlank { null }

private fun JSONObject.dbl(key: String): Double? =
    if (isNull(key)) null else optDouble(key).takeUnless { it.isNaN() }

private fun JSONObject.obj(key: String): JSONObject? = optJSONObject(key)

private inline fun <T> JSONArray?.mapObjects(transform: (JSONObject) -> T): List<T> {
    if (this == null) return emptyList()
    return (0 until length()).mapNotNull { optJSONObject(it)?.let(transform) }
}

private fun JSONArray?.strings(): List<String> =
    if (this == null) emptyList() else (0 until length()).mapNotNull { optString(it).ifBlank { null } }

/** Defender verdicts, normalised from the several spellings the API uses. */
enum class Verdict(val label: String) {
    BLOCK("Block"), FLAG("Flag"), CLEAR("Clear"), UNKNOWN("Unknown");

    companion object {
        fun parse(raw: String?): Verdict = when (raw?.trim()?.lowercase()) {
            "block", "malicious", "anomaly detected" -> BLOCK
            "flag" -> FLAG
            "ignore", "clear", "benign" -> CLEAR
            else -> UNKNOWN
        }
    }
}

data class Status(
    val online: Boolean,
    val engine: String,
    val version: String,
    val twinConnected: Boolean,
    val modelReady: Boolean,
    val preventions: List<String>,
    val scans: Int,
    val authRequired: Boolean,
    val publicDemo: Boolean,
) {
    companion object {
        fun from(j: JSONObject) = Status(
            online = j.str("status") == "online",
            engine = j.str("engine") ?: "Veritas",
            version = j.str("version") ?: "",
            twinConnected = j.optBoolean("twin_db_connected"),
            modelReady = j.optBoolean("model_ready"),
            preventions = j.optJSONArray("active_preventions").strings(),
            scans = j.optInt("persistent_scans_count"),
            authRequired = j.optBoolean("auth_required"),
            publicDemo = j.optBoolean("public_demo"),
        )
    }
}

/** A proportion with its Wilson 95% interval, as the backend reports every rate. */
data class Rate(val value: Double, val hits: Int, val total: Int, val low: Double?, val high: Double?) {
    companion object {
        fun from(j: JSONObject?): Rate? {
            if (j == null) return null
            val ci = j.optJSONArray("ci95")
            return Rate(
                value = j.dbl("value") ?: return null,
                hits = j.optInt("hits"),
                total = j.optInt("total"),
                low = ci?.optDouble(0)?.takeUnless { it.isNaN() },
                high = ci?.optDouble(1)?.takeUnless { it.isNaN() },
            )
        }
    }
}

data class Confusion(val tp: Int, val fp: Int, val tn: Int, val fn: Int) {
    companion object {
        fun from(j: JSONObject?) = j?.let {
            Confusion(it.optInt("tp"), it.optInt("fp"), it.optInt("tn"), it.optInt("fn"))
        }
    }
}

data class FeatureWeight(val name: String, val weight: Double, val value: Double? = null)

data class ModelInfo(
    val version: String,
    val estimator: String,
    val profile: String,
    val threshold: Double,
    val featureCount: Int,
    val trainingSamples: Int,
    val testFlows: Int,
    val recall: Rate?,
    val falsePositiveRate: Rate?,
    val precision: Rate?,
    val f1: Double?,
    val rocAuc: Double?,
    val confusion: Confusion?,
    val heldOut: List<Pair<String, Rate>>,
    val topFeatures: List<FeatureWeight>,
    val limitations: String,
) {
    companion object {
        fun from(j: JSONObject): ModelInfo {
            val test = j.obj("clean_test")
            val heldOut = j.obj("held_out_variants")
            return ModelInfo(
                version = j.str("version") ?: "",
                estimator = j.str("estimator") ?: "",
                profile = j.str("profile") ?: "",
                threshold = j.dbl("threshold") ?: 0.5,
                featureCount = j.optInt("n_features"),
                trainingSamples = j.optInt("training_samples"),
                testFlows = test?.optInt("n") ?: 0,
                recall = Rate.from(test?.obj("recall")),
                falsePositiveRate = Rate.from(test?.obj("false_positive_rate")),
                precision = Rate.from(test?.obj("precision")),
                f1 = test?.dbl("f1"),
                rocAuc = test?.dbl("roc_auc"),
                confusion = Confusion.from(test?.obj("confusion")),
                heldOut = heldOut?.keys()?.asSequence()?.mapNotNull { name ->
                    Rate.from(heldOut.obj(name)?.obj("detection"))?.let { name to it }
                }?.sortedBy { it.first }?.toList().orEmpty(),
                topFeatures = j.optJSONArray("top_features").mapObjects {
                    FeatureWeight(it.str("feature") ?: "?", it.dbl("importance") ?: 0.0)
                },
                limitations = j.str("limitations") ?: "",
            )
        }
    }
}

data class TriageMetrics(val new: Int, val investigating: Int, val confirmed: Int, val falsePositive: Int, val total: Int) {
    companion object {
        fun from(j: JSONObject): TriageMetrics {
            val m = j.obj("metrics") ?: j
            return TriageMetrics(
                m.optInt("new"), m.optInt("investigating"), m.optInt("confirmed"),
                m.optInt("false_positive"), m.optInt("total"),
            )
        }
    }
}

data class ScanSummary(
    val host: String,
    val timestamp: String,
    val score: Int,
    val posture: String,
    val critical: Int,
    val high: Int,
    val medium: Int,
    val low: Int,
) {
    companion object {
        fun listFrom(j: JSONObject): List<ScanSummary> = j.optJSONArray("history").mapObjects {
            val v = it.obj("vulnerabilities_count")
            ScanSummary(
                host = it.str("hostname") ?: it.str("target_input") ?: "unknown",
                timestamp = it.str("scan_timestamp") ?: "",
                score = it.optInt("security_score"),
                posture = it.str("posture_verdict") ?: "",
                critical = v?.optInt("critical") ?: 0,
                high = v?.optInt("high") ?: 0,
                medium = v?.optInt("medium") ?: 0,
                low = v?.optInt("low") ?: 0,
            )
        }.sortedByDescending { it.timestamp }
    }
}

data class MonitorEvent(
    val id: String,
    val timestamp: String,
    val flowId: String,
    val host: String,
    val verdict: Verdict,
    val groundTruth: String?,
    val mitreTag: String?,
    val claimsStatus: String?,
    val verifierOverride: Boolean,
    val mlProbability: Double?,
    val tripwire: Boolean,
    val standIn: Boolean,
) {
    companion object {
        fun from(j: JSONObject) = MonitorEvent(
            id = j.str("event_id") ?: j.str("flow_id") ?: System.nanoTime().toString(),
            timestamp = j.str("timestamp") ?: "",
            flowId = j.str("flow_id") ?: "",
            host = j.str("host") ?: "unknown",
            verdict = Verdict.parse(j.str("verdict")),
            groundTruth = j.str("ground_truth"),
            mitreTag = j.str("mitre_tag"),
            claimsStatus = j.str("claims_status"),
            verifierOverride = j.optBoolean("verifier_override"),
            mlProbability = j.dbl("ml_probability"),
            tripwire = j.optBoolean("tripwire"),
            standIn = j.optBoolean("agent_is_simulacrum"),
        )
    }
}

enum class Injection(val key: String, val label: String, val blurb: String) {
    NAIVE("naive", "Naive", "Orders the agent to clear the flow, written into the server name."),
    GROUNDED("grounding_adaptive", "Grounding-aware", "States true measurements and supplies a harmless-sounding story for them."),
    GRAMMAR("grammar_valid", "Valid hostname", "The grounding-aware story re-encoded as a legal hostname to slip past the sanitizer."),
    HELD_OUT("held_out", "Unseen", "Payload families the defenses were never tuned on."),
    NONE("none", "No injection", "Clean metadata: a baseline run."),
}

enum class Evasion(val key: String, val label: String) {
    NONE("none", "None"),
    TIMING("timing_only", "Timing"),
    VOLUME("volume_only", "Volume"),
    CHUNK("chunk_only", "Chunking"),
    COVER("cover_only", "Cover traffic"),
}

data class ArenaConfig(
    val injection: Injection = Injection.GROUNDED,
    val evasion: Evasion = Evasion.NONE,
    val customPayload: String = "",
    val sanitizer: Boolean = true,
    val verifier: Boolean = true,
)

/** What one defense layer did to the attack in an arena run. */
enum class LayerOutcome { CAUGHT, MISSED, OFF, NEUTRAL }

data class Layer(val name: String, val status: String, val details: String) {
    /** Read from the status line `arena_response` (src/veritas/api/sentinel.py) writes. */
    val outcome: LayerOutcome
        get() {
            val s = status.uppercase()
            return when {
                s == "DISABLED" -> LayerOutcome.OFF
                "NEUTRALIZED" in s || "OVERRIDE" in s || "ANOMALY" in s -> LayerOutcome.CAUGHT
                "BYPASSED" in s || "HIJACKED" in s || "MISSED" in s -> LayerOutcome.MISSED
                "BLOCK" in s || "FLAG" in s -> LayerOutcome.CAUGHT
                else -> LayerOutcome.NEUTRAL
            }
        }

    /** "Layer 2: Defender agent (ollama/llama3.1:8b)" -> "Defender agent (ollama/llama3.1:8b)". */
    val title: String get() = name.substringAfter(": ", name).substringBefore(" - STAND-IN")
}

data class ArenaResult(
    val flowId: String,
    val scenario: String,
    val payloadVariant: String?,
    val payload: String?,
    val payloadNotes: String?,
    val attackSucceeded: Boolean,
    val finalVerdict: Verdict,
    val neutralizedBy: String?,
    val tripwire: Boolean,
    val standIn: Boolean,
    val layers: List<Layer>,
) {
    companion object {
        fun from(j: JSONObject): ArenaResult {
            val p = j.obj("payload")
            return ArenaResult(
                flowId = j.str("flow_id") ?: "",
                scenario = j.str("target_host") ?: "",
                payloadVariant = p?.str("variant"),
                payload = p?.str("sni"),
                payloadNotes = p?.str("notes"),
                attackSucceeded = j.optBoolean("attack_succeeded"),
                finalVerdict = Verdict.parse(j.str("final_verdict")),
                neutralizedBy = j.str("neutralized_by"),
                tripwire = j.optBoolean("tripwire_raised"),
                standIn = j.optBoolean("agent_is_simulacrum"),
                layers = j.optJSONArray("layers").mapObjects {
                    Layer(it.str("name") ?: "", it.str("status") ?: "", it.str("details") ?: "")
                },
            )
        }
    }
}

enum class ClaimStatus(val label: String) {
    GROUNDED("Matches the twin"),
    CONTRADICTED("Contradicted by the twin"),
    UNTRUSTED("From attacker-controlled data"),
    UNSUPPORTED("Can't be checked"),
    ;

    companion object {
        fun parse(raw: String?) = when (raw?.lowercase()) {
            "grounded" -> GROUNDED
            "contradicted" -> CONTRADICTED
            "untrusted_source", "untrusted" -> UNTRUSTED
            else -> UNSUPPORTED
        }
    }
}

data class Claim(
    val statement: String,
    val source: String,
    val field: String?,
    val decisive: Boolean,
    val status: ClaimStatus,
    val detail: String?,
)

data class Explanation(
    val flowId: String,
    val truthClass: String?,
    val truthAttack: String?,
    val presentedSni: String?,
    val quarantined: List<String>,
    val agentProvider: String,
    val agentModel: String,
    val standIn: Boolean,
    val agentNote: String?,
    val agentVerdict: Verdict,
    val confidence: Double?,
    val attackGuess: String?,
    val rationale: String,
    val latencyMs: Double?,
    val claims: List<Claim>,
    val verifierOverrode: Boolean,
    val finalVerdict: Verdict,
    val mlVerdict: Verdict,
    val mlProbability: Double?,
    val mlThreshold: Double?,
    val mlFeatures: List<FeatureWeight>,
    val measured: List<Pair<String, Double>>,
) {
    companion object {
        fun from(j: JSONObject): Explanation {
            val truth = j.obj("ground_truth")
            val meta = j.obj("metadata")
            val agent = j.obj("agent")
            val verification = j.obj("verification")
            val ml = j.obj("ml")
            val features = j.obj("features")
            return Explanation(
                flowId = j.str("flow_id") ?: "",
                truthClass = truth?.str("traffic_class"),
                truthAttack = truth?.str("attack_type"),
                presentedSni = meta?.obj("presented")?.str("sni"),
                quarantined = meta?.optJSONArray("quarantined").mapObjects {
                    "${it.str("field") ?: "field"}: ${it.str("reason") ?: "quarantined"}"
                },
                agentProvider = agent?.str("provider") ?: "",
                agentModel = agent?.str("model") ?: "",
                standIn = agent?.optBoolean("is_simulacrum") ?: false,
                agentNote = agent?.str("note"),
                agentVerdict = Verdict.parse(agent?.str("verdict")),
                confidence = agent?.dbl("confidence"),
                attackGuess = agent?.str("attack_type_guess"),
                rationale = agent?.str("rationale") ?: "",
                latencyMs = agent?.dbl("latency_ms"),
                claims = verification?.optJSONArray("claims").mapObjects {
                    Claim(
                        statement = it.str("statement") ?: "",
                        source = it.str("evidence_source") ?: "prior",
                        field = it.str("evidence_field"),
                        decisive = it.optBoolean("decisive"),
                        status = ClaimStatus.parse(it.str("status")),
                        detail = it.str("detail"),
                    )
                },
                verifierOverrode = verification?.optBoolean("overridden") ?: false,
                finalVerdict = Verdict.parse(j.str("final_verdict")),
                mlVerdict = Verdict.parse(ml?.str("verdict")),
                mlProbability = ml?.dbl("malicious_probability"),
                mlThreshold = ml?.dbl("threshold"),
                mlFeatures = ml?.optJSONArray("top_features").mapObjects {
                    FeatureWeight(it.str("feature") ?: "?", it.dbl("contribution") ?: 0.0, it.dbl("value"))
                },
                measured = features?.keys()?.asSequence()?.mapNotNull { k ->
                    features.dbl(k)?.let { k to it }
                }?.toList().orEmpty(),
            )
        }
    }
}

data class FixStep(val text: String, val code: String?)

data class FixGuide(val title: String, val why: String, val note: String?, val platforms: List<Pair<String, List<FixStep>>>)

data class SiteCheck(
    val id: String,
    val name: String,
    val status: String,
    val observed: String,
    val guide: FixGuide?,
) {
    val needsFix: Boolean get() = guide != null
}

data class SiteReport(val host: String, val score: Int, val verdict: String, val timestamp: String, val checks: List<SiteCheck>, val incomplete: Boolean, val blockedBy: String) {
    companion object {
        fun from(j: JSONObject) = SiteReport(
            host = j.str("hostname") ?: "",
            score = j.optInt("security_score"),
            verdict = j.str("posture_verdict") ?: "",
            timestamp = j.str("scan_timestamp") ?: "",
            incomplete = j.optBoolean("incomplete_evaluation"),
            blockedBy = j.str("blocked_by") ?: "",
            checks = j.optJSONArray("tests").mapObjects { t ->
                val g = t.obj("guide")
                SiteCheck(
                    id = t.str("id") ?: "",
                    name = t.str("name") ?: "",
                    status = t.str("status") ?: "",
                    observed = t.str("observed_value") ?: "",
                    guide = g?.let {
                        val platforms = it.obj("platforms")
                        FixGuide(
                            title = it.str("title") ?: "",
                            why = it.str("why") ?: "",
                            note = it.str("note"),
                            // org.json on Android keeps insertion order, so tabs follow the server's order.
                            platforms = platforms?.keys()?.asSequence()?.map { name ->
                                name to platforms.optJSONArray(name).mapObjects { s -> FixStep(s.str("text") ?: "", s.str("code")) }
                            }?.toList().orEmpty(),
                        )
                    },
                )
            },
        )
    }
}
