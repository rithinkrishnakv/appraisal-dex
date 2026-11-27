"""
Appraisal: DEX — Regression tests for the 2026-11-07 false-positive fixes.

Each test maps to a verified false positive from the Clubhouse run
(see appraisal/VERIFICATION.md in the hunt workspace):
  1. Parallel scan failing silently (orchestrator sequential fallback)
  2. Stripe publishable keys (pk_) reported as secret API keys
  3. Facebook-token regex matching base64 PNG data
  4. Component module ignoring android:permission + per-filter duplicates
  5. "Unsigned APK" verdict on a v2+v3 signed APK
  6. String-pool co-presence ranked S/SS (ObjectInputStream → SS 9.8)
"""

import sys
from pathlib import Path
from unittest.mock import MagicMock, patch
from xml.etree import ElementTree as ET

sys.path.insert(0, str(Path(__file__).parent.parent))

from appraisal.models import Rank, AppraisalResult
from appraisal.engine.base_module import BaseModule
from appraisal.engine.loader import ManifestComponent
from appraisal.models import SkillType


# ─────────────────────────────────────────────────────────────────────────────
#  Test Helpers (same MagicMock-context pattern as test_owasp_modules.py)
# ─────────────────────────────────────────────────────────────────────────────

def make_ctx(strings=None, permissions=None, components=None,
             package="com.test.app", min_sdk=21, target_sdk=33,
             file_list=None, apk_path="/tmp/test.apk",
             manifest_xml="", apk=None):
    ctx = MagicMock()
    ctx.package_name   = package
    ctx.app_name       = "Test App"
    ctx.version_name   = "1.0"
    ctx.version_code   = "1"
    ctx.min_sdk        = min_sdk
    ctx.target_sdk     = target_sdk
    ctx.permissions    = permissions or []
    ctx.components     = components or []
    ctx.strings_pool   = strings or []
    ctx.file_list      = file_list or []
    ctx.apk_path       = apk_path
    ctx.manifest_xml   = manifest_xml
    ctx.has_native_libs      = False
    ctx.native_lib_names     = []
    ctx.has_network_security_config = False
    ctx.network_security_config_xml = None
    ctx.has_backup_rules = False
    ctx.raw_bytes      = b""
    ctx.sha256         = "a" * 64
    ctx.md5            = "b" * 32
    ctx.size_bytes     = 1024
    ctx.apk            = apk

    manifest = ET.Element("manifest")
    manifest.append(ET.Element("application"))
    ctx.manifest_tree  = manifest

    ctx.analysis.get_classes.return_value = []
    ctx.app_classes = []
    ctx.dex_list = []
    return ctx


# ─────────────────────────────────────────────────────────────────────────────
#  Fix 2 — Stripe publishable keys are public by design
# ─────────────────────────────────────────────────────────────────────────────

class TestStripeKeyClassification:
    PK = "pk_live_" + "a1B2" * 12          # publishable — public by design
    SK = "sk_live_" + "c3D4" * 12          # secret — must still fire
    RK = "rk_test_" + "e5F6" * 12          # restricted secret — must fire

    def test_publishable_key_is_not_a_secret_finding(self):
        from appraisal.modules.crypto_module import CryptoModule
        findings = CryptoModule().run(make_ctx(strings=[self.PK]))
        assert not any(f.id == "CRYPTO-SECRET-STRIPE" for f in findings)

    def test_publishable_key_gets_informational_note(self):
        from appraisal.modules.crypto_module import CryptoModule
        findings = CryptoModule().run(make_ctx(strings=[self.PK]))
        info = [f for f in findings if f.id == "CRYPTO-PUBKEY-STRIPE"]
        assert len(info) == 1
        assert info[0].rank == Rank.F

    def test_secret_key_still_fires(self):
        from appraisal.modules.crypto_module import CryptoModule
        findings = CryptoModule().run(make_ctx(strings=[self.SK]))
        assert any(f.id == "CRYPTO-SECRET-STRIPE" for f in findings)

    def test_restricted_key_still_fires(self):
        from appraisal.modules.crypto_module import CryptoModule
        findings = CryptoModule().run(make_ctx(strings=[self.RK]))
        assert any(f.id == "CRYPTO-SECRET-STRIPE" for f in findings)


# ─────────────────────────────────────────────────────────────────────────────
#  Fix 3 — Facebook-token regex must not match base64 PNG data
# ─────────────────────────────────────────────────────────────────────────────

class TestFacebookTokenBlobContext:
    TOKEN = "EAAA" + "Z" * 80
    PNG_URI = ("data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAAB"
               "CAYAAAAfFcSJAAAADUlEQVR42mP8z8DwHwAFAAH/q842iQAAAABJ"
               "RU5ErkJggg==")
    # An EAA… run buried inside PNG base64 payload data
    PNG_WITH_EAA = ("data:image/png;base64,iVBORw0KGgoAAAANSUhE"
                    "EAAA" + "q" * 60 + "AAAABJRU5ErkJggg==")

    def test_helper_rejects_data_uri_payload(self):
        from appraisal.modules.sdk_module import match_embedded_in_blob
        host = self.PNG_WITH_EAA
        start = host.index("EAAA")
        end = start + 4 + 60
        assert match_embedded_in_blob(host, start, end) is True

    def test_helper_rejects_raw_base64_blob(self):
        from appraisal.modules.sdk_module import match_embedded_in_blob
        host = "QUJDREVGRw" * 40 + "EAAA" + "q" * 60 + "/w"
        start = host.index("EAAA")
        assert match_embedded_in_blob(host, start, start + 64) is True

    def test_helper_accepts_standalone_token(self):
        from appraisal.modules.sdk_module import match_embedded_in_blob
        assert match_embedded_in_blob(self.TOKEN, 0, len(self.TOKEN)) is False

    def test_helper_accepts_quoted_token(self):
        from appraisal.modules.sdk_module import match_embedded_in_blob
        host = '{"access_token": "' + self.TOKEN + '"}'
        start = host.index("EAAA")
        assert match_embedded_in_blob(host, start, start + len(self.TOKEN)) is False

    def test_module_ignores_png_blob_match(self):
        from appraisal.modules.sdk_module import SDKFingerprintModule as SDKModule
        findings = SDKModule().run(make_ctx(strings=[self.PNG_WITH_EAA]))
        assert not any(f.id.startswith("SDK-CRED-FACEBOOK") for f in findings)

    def test_module_flags_real_token(self):
        from appraisal.modules.sdk_module import SDKFingerprintModule as SDKModule
        findings = SDKModule().run(make_ctx(strings=[self.TOKEN]))
        assert any(f.id.startswith("SDK-CRED-FACEBOOK") for f in findings)


# ─────────────────────────────────────────────────────────────────────────────
#  Fix 5 — signing verdict comes from androguard, not META-INF files
# ─────────────────────────────────────────────────────────────────────────────

class _ApkStub:
    """Minimal stand-in for androguard's APK object."""
    def __init__(self, v1=False, v2=False, v3=False, v31=False):
        self._s = {"v1": v1, "v2": v2, "v3": v3, "v31": v31}
    def is_signed_v1(self):  return self._s["v1"]
    def is_signed_v2(self):  return self._s["v2"]
    def is_signed_v3(self):  return self._s["v3"]
    def is_signed_v31(self): return self._s["v31"]


class TestSigningSchemes:
    def test_v2_v3_signed_apk_is_not_unsigned(self):
        from appraisal.modules.supply_chain_module import SupplyChainSentinelModule
        ctx = make_ctx(file_list=["classes.dex", "AndroidManifest.xml"],
                       apk=_ApkStub(v2=True, v3=True))
        findings = SupplyChainSentinelModule().run(ctx)
        assert not any(f.id == "M2-UNSIGNED" for f in findings)

    def test_truly_unsigned_apk_still_flagged(self):
        from appraisal.modules.supply_chain_module import SupplyChainSentinelModule
        ctx = make_ctx(file_list=["classes.dex", "AndroidManifest.xml"],
                       apk=_ApkStub())
        findings = SupplyChainSentinelModule().run(ctx)
        assert any(f.id == "M2-UNSIGNED" for f in findings)

    def test_v1_signed_apk_is_not_unsigned(self):
        from appraisal.modules.supply_chain_module import SupplyChainSentinelModule
        ctx = make_ctx(
            file_list=["classes.dex", "META-INF/CERT.RSA", "META-INF/CERT.SF"],
            apk=_ApkStub(v1=True))
        findings = SupplyChainSentinelModule().run(ctx)
        assert not any(f.id == "M2-UNSIGNED" for f in findings)


# ─────────────────────────────────────────────────────────────────────────────
#  Fix 4 — permission-guarded components + per-component dedupe
# ─────────────────────────────────────────────────────────────────────────────

def _comp(name, ctype, permission=None, filters=()):
    return ManifestComponent(
        name=name, component_type=ctype, exported=True,
        permission=permission, intent_filters=tuple(filters),
    )


class TestComponentPermissionGuard:
    def test_system_permission_guarded_service_not_flagged(self):
        from appraisal.modules.component_module import ComponentExposureModule
        comp = _comp(".SystemJobService", "service",
                     permission="android.permission.BIND_JOB_SERVICE")
        findings = ComponentExposureModule().run(make_ctx(components=[comp]))
        assert not any(f.id.startswith("COMP-SVC-") for f in findings)

    def test_unguarded_service_still_flagged(self):
        from appraisal.modules.component_module import ComponentExposureModule
        comp = _comp(".OpenService", "service", permission=None)
        findings = ComponentExposureModule().run(make_ctx(components=[comp]))
        assert any(f.id.startswith("COMP-SVC-") for f in findings)

    def test_implicit_intent_deduped_per_component(self):
        from appraisal.modules.component_module import ComponentExposureModule
        filt = {"actions": ["android.intent.action.VIEW"],
                "categories": ["android.intent.category.DEFAULT"], "data": []}
        comp = _comp(".MainActivity", "activity", filters=[filt, filt, filt])
        findings = ComponentExposureModule().run(make_ctx(components=[comp]))
        implicit = [f for f in findings if f.id.startswith("COMP-IMPLICIT-")]
        assert len(implicit) == 1


class TestDeepLinkAggregation:
    def test_one_http_finding_per_component(self):
        from appraisal.modules.deeplink_module import DeepLinkModule
        filt = {
            "actions": ["android.intent.action.VIEW"],
            "categories": ["android.intent.category.BROWSABLE",
                           "android.intent.category.DEFAULT"],
            "data": [
                {"scheme": "https", "host": "example.com", "pathPrefix": "/a"},
                {"scheme": "https", "host": "example.com", "pathPrefix": "/b"},
                {"scheme": "http",  "host": "example.com", "pathPrefix": "/c"},
            ],
        }
        comp = _comp(".MainActivity", "activity", filters=[filt])
        findings = DeepLinkModule().run(make_ctx(components=[comp]))
        http = [f for f in findings if f.id.startswith("DEEPLINK-HTTP-")]
        assert len(http) == 1
        assert any("/a" in ev for ev in http[0].evidence)


# ─────────────────────────────────────────────────────────────────────────────
#  Fix 6 — string-pool presence is capped and labelled unverified
# ─────────────────────────────────────────────────────────────────────────────

class TestStringPoolRankCap:
    def test_objectinputstream_presence_not_critical(self):
        from appraisal.modules.input_validation_module import InputValidationModule
        findings = InputValidationModule().run(
            make_ctx(strings=["Ljava/io/ObjectInputStream;", "readObject"]))
        deser = [f for f in findings if f.id.startswith("M4-DESER-")]
        assert deser, "expected the deserialization observation to still exist"
        for f in deser:
            assert f.rank.base_score <= Rank.B.base_score
            assert f.title.startswith("[UNVERIFIED")
            assert "unverified-string-presence" in f.tags


# ─────────────────────────────────────────────────────────────────────────────
#  Fix 1 — sequential fallback + INCOMPLETE status plumbing
# ─────────────────────────────────────────────────────────────────────────────

class _BoomModule(BaseModule):
    SKILL_NAME = "Boom Skill"
    SKILL_TYPE = SkillType.PASSIVE
    def run(self, ctx):
        raise RuntimeError("boom")


class _GoodModule(BaseModule):
    SKILL_NAME = "Good Skill"
    SKILL_TYPE = SkillType.PASSIVE
    def run(self, ctx):
        return []


class _FakeCtx:
    def __enter__(self): return self
    def __exit__(self, *a): return False


class TestSequentialFallback:
    def test_retry_recovers_and_isolates_failures(self):
        from appraisal.engine.orchestrator import Orchestrator, ModuleError
        orch = Orchestrator(modules=[_BoomModule, _GoodModule])
        orch.module_errors = [
            ModuleError("Boom Skill", Exception("pool died")),
            ModuleError("Good Skill", Exception("pool died")),
        ]
        with patch("appraisal.engine.orchestrator.load_apk",
                   return_value=_FakeCtx()):
            recovered = orch._retry_failed_sequentially("/tmp/whatever.apk")
        assert recovered == []
        assert [e.module_name for e in orch.module_errors] == ["Boom Skill"]

    def test_incomplete_status_in_json(self):
        result = AppraisalResult(
            apk_path="/tmp/x.apk", package_name="com.x", app_name="X",
            version_name="1", version_code="1", min_sdk=21, target_sdk=33,
            findings=[], scan_status="INCOMPLETE",
            failed_modules=["Boom Skill"],
        )
        summary = result.to_dict()["summary"]
        assert summary["scan_status"] == "INCOMPLETE"
        assert summary["failed_modules"] == ["Boom Skill"]
        assert summary["highest_rank"] == "INCOMPLETE"  # never "CLEAN"
