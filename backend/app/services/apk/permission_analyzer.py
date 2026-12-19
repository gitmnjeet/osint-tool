from dataclasses import dataclass
from typing import Dict, List, Tuple

STATIC_LIMITATION_TEXT = (
    "Manifest declaration indicates declared capability only; it does not verify "
    "runtime invocation, user consent, or malicious behavior."
)

# Catalog mapping Android permissions -> (category, severity, rationale)
PERMISSION_RULES: Dict[str, Tuple[str, str, str]] = {
    "android.permission.BIND_ACCESSIBILITY_SERVICE": (
        "DEVICE_ADMIN_ACCESSIBILITY",
        "HIGH",
        "Requests Android Accessibility Service binding, which can inspect screen content or automate UI actions if enabled by the user.",
    ),
    "android.permission.BIND_DEVICE_ADMIN": (
        "DEVICE_ADMIN_ACCESSIBILITY",
        "HIGH",
        "Requests Device Administrator capability, commonly used by enterprise MDM tools as well as persistence-oriented applications.",
    ),
    "android.permission.SYSTEM_ALERT_WINDOW": (
        "OVERLAY_UI",
        "HIGH",
        "Allows drawing overlays above other applications, which supports floating widgets or UI-redressing workflows.",
    ),
    "android.permission.REQUEST_INSTALL_PACKAGES": (
        "INSTALL_PACKAGES",
        "HIGH",
        "Permits prompting package installation outside the primary store, requiring review of update or sideloading sources.",
    ),
    "android.permission.READ_SMS": (
        "SMS_MESSAGING",
        "HIGH",
        "Grants access to stored SMS messages; relevant to messaging, OTP helpers, or unauthorized message collection.",
    ),
    "android.permission.RECEIVE_SMS": (
        "SMS_MESSAGING",
        "HIGH",
        "Allows monitoring incoming SMS broadcasts in real time.",
    ),
    "android.permission.SEND_SMS": (
        "SMS_MESSAGING",
        "HIGH",
        "Permits sending outbound SMS messages directly from the application.",
    ),
    "android.permission.READ_CALL_LOG": (
        "CALL_TELEPHONY",
        "MEDIUM",
        "Grants read access to device call history records.",
    ),
    "android.permission.CALL_PHONE": (
        "CALL_TELEPHONY",
        "MEDIUM",
        "Allows initiating phone calls without routing through the default dialer confirmation screen.",
    ),
    "android.permission.READ_PHONE_STATE": (
        "CALL_TELEPHONY",
        "MEDIUM",
        "Permits reading cellular carrier, call state, and device identifiers subject to Android OS restrictions.",
    ),
    "android.permission.ACCESS_FINE_LOCATION": (
        "LOCATION",
        "MEDIUM",
        "Requests precise GPS/network location access.",
    ),
    "android.permission.ACCESS_BACKGROUND_LOCATION": (
        "LOCATION",
        "HIGH",
        "Requests location access even while the app has no active foreground UI.",
    ),
    "android.permission.READ_CONTACTS": (
        "CONTACTS_DATA",
        "MEDIUM",
        "Grants read access to the device address book contacts.",
    ),
    "android.permission.RECORD_AUDIO": (
        "CAMERA_MICROPHONE",
        "MEDIUM",
        "Allows capturing microphone audio during authorized app workflows.",
    ),
    "android.permission.CAMERA": (
        "CAMERA_MICROPHONE",
        "MEDIUM",
        "Grants access to device camera hardware.",
    ),
    "android.permission.READ_EXTERNAL_STORAGE": (
        "STORAGE_FILES",
        "LOW",
        "Requests shared external storage read access.",
    ),
    "android.permission.WRITE_EXTERNAL_STORAGE": (
        "STORAGE_FILES",
        "LOW",
        "Requests shared external storage write access.",
    ),
    "android.permission.MANAGE_EXTERNAL_STORAGE": (
        "STORAGE_FILES",
        "MEDIUM",
        "Requests broad filesystem read/write access across shared device storage.",
    ),
    "android.permission.RECEIVE_BOOT_COMPLETED": (
        "LIFECYCLE_PERSISTENCE",
        "LOW",
        "Allows starting background tasks automatically after device boot completes.",
    ),
    "android.permission.INTERNET": (
        "NETWORK_SYSTEM",
        "INFO",
        "Permits opening network sockets; standard for connected apps and required for remote API communication.",
    ),
    "android.permission.ACCESS_NETWORK_STATE": (
        "NETWORK_SYSTEM",
        "INFO",
        "Allows checking whether network connectivity is currently available.",
    ),
}

SEVERITY_ORDER = {"HIGH": 0, "MEDIUM": 1, "LOW": 2, "INFO": 3}


@dataclass
class PermissionFindingResult:
    permission_name: str
    category: str
    severity: str
    rationale: str
    limitation: str


def analyze_declared_permissions(permissions: List[str]) -> List[PermissionFindingResult]:
    """Produce explainable static permission findings without implying malicious intent."""
    findings: List[PermissionFindingResult] = []
    seen: set[str] = set()

    for perm in permissions:
        clean = (perm or "").strip()
        if not clean or clean in seen:
            continue
        seen.add(clean)

        if clean in PERMISSION_RULES:
            category, severity, rationale = PERMISSION_RULES[clean]
            findings.append(
                PermissionFindingResult(
                    permission_name=clean,
                    category=category,
                    severity=severity,
                    rationale=rationale,
                    limitation=STATIC_LIMITATION_TEXT,
                )
            )
        elif clean.startswith("android.permission."):
            findings.append(
                PermissionFindingResult(
                    permission_name=clean,
                    category="STANDARD_OTHER",
                    severity="INFO",
                    rationale="Standard Android permission declared in manifest.",
                    limitation=STATIC_LIMITATION_TEXT,
                )
            )
        else:
            findings.append(
                PermissionFindingResult(
                    permission_name=clean,
                    category="CUSTOM_OR_THIRD_PARTY",
                    severity="LOW",
                    rationale="Custom or vendor-specific permission declared; verify whether it gates exported IPC components.",
                    limitation=STATIC_LIMITATION_TEXT,
                )
            )

    findings.sort(key=lambda f: (SEVERITY_ORDER.get(f.severity, 9), f.permission_name))
    return findings
