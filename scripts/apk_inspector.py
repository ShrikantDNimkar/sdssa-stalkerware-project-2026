#!/usr/bin/env python3
# Authors: Shrikant Dineshchandra Nimkar (025639662E), Eris Mustafa (025640773C)

import argparse
import hashlib
import json
import zipfile
from collections import Counter
from pathlib import Path

from androguard.core.apk import APK
from androguard.core.dex import DEX


API_CATEGORIES = {
    "SMS access and messaging": (
        "android/telephony/SmsMessage",
        "android/telephony/SmsManager",
    ),
    "Telephony and SIM identity": (
        "android/telephony/TelephonyManager",
        "android/telephony/SubscriptionManager",
    ),
    "Call logs and contacts": (
        "android/provider/CallLog",
        "android/provider/ContactsContract",
    ),
    "Location": (
        "android/location/",
        "com/google/android/gms/location/",
    ),
    "Audio recording": (
        "android/media/MediaRecorder",
        "android/media/AudioRecord",
    ),
    "Camera": (
        "android/hardware/Camera",
        "android/hardware/camera2/",
    ),
    "Content provider access": (
        "android/content/ContentResolver",
    ),
    "Network communication": (
        "java/net/HttpURLConnection;->connect",
        "java/net/HttpURLConnection;->getOutputStream",
        "java/net/HttpURLConnection;->getInputStream",
        "java/net/HttpURLConnection;->getResponseCode",
        "org/apache/http/client/HttpClient;->execute",
        "org/apache/http/impl/client/DefaultHttpClient;->execute",
        "okhttp3/Call;->execute",
        "okhttp3/Call;->enqueue",
        "okhttp/Call;->execute",
        "okhttp/Call;->enqueue",
    ),
    "File access": (
        "java/io/File;",
        "java/io/FileInputStream",
        "java/io/FileOutputStream",
        "java/io/RandomAccessFile",
    ),
    "Application inventory": (
        "android/content/pm/PackageManager",
        "getInstalledPackages",
        "getInstalledApplications",
    ),
    "Background execution": (
        "android/app/Service",
        "android/app/AlarmManager",
        "android/app/job/JobScheduler",
        "android/content/BroadcastReceiver",
    ),
    "Device and administration controls": (
        "android/app/admin/DevicePolicyManager",
        "setComponentEnabledSetting",
        "android/provider/Settings$Secure;->put",
        "android/provider/Settings$System;->put",
    ),
}


def get_apk_info(apk_path):
    apk = APK(str(apk_path))

    def safe_call(method_name):
        method = getattr(apk, method_name, None)
        if not callable(method):
            return []
        try:
            result = method()
            return sorted(result) if isinstance(result, (list, set, tuple)) else result
        except Exception as exc:
            return {"error": str(exc)}

    with zipfile.ZipFile(apk_path) as archive:
        dex_files = sorted(
            name for name in archive.namelist()
            if name == "classes.dex"
            or (name.startswith("classes") and name.endswith(".dex"))
        )

    return {
        "apk_file": apk_path.name,
        "sha256": hashlib.sha256(apk_path.read_bytes()).hexdigest(),
        "package": safe_call("get_package"),
        "version_name": safe_call("get_androidversion_name"),
        "version_code": safe_call("get_androidversion_code"),
        "permissions": safe_call("get_permissions"),
        "activities": safe_call("get_activities"),
        "services": safe_call("get_services"),
        "receivers": safe_call("get_receivers"),
        "providers": safe_call("get_providers"),
        "dex_files": dex_files,
    }


def classify_api(reference):
    return [
        category
        for category, patterns in API_CATEGORIES.items()
        if any(pattern in reference for pattern in patterns)
    ]


def analyze_dex(apk_path):
    findings = {}
    category_occurrences = Counter()
    classes_scanned = 0
    methods_scanned = 0
    methods_with_code = 0
    invoke_instructions = 0

    with zipfile.ZipFile(apk_path) as archive:
        dex_files = sorted(
            name for name in archive.namelist()
            if name == "classes.dex"
            or (name.startswith("classes") and name.endswith(".dex"))
        )

        for dex_file in dex_files:
            dex = DEX(archive.read(dex_file))

            for cls in dex.get_classes():
                classes_scanned += 1
                class_name = cls.get_name()

                for method in cls.get_methods():
                    methods_scanned += 1
                    code = method.get_code()

                    if not code:
                        continue

                    methods_with_code += 1

                    for instruction in code.get_bc().get_instructions():
                        if not instruction.get_name().startswith("invoke-"):
                            continue

                        invoke_instructions += 1

                        for operand in instruction.get_operands():
                            if not (
                                isinstance(operand, tuple)
                                and len(operand) >= 3
                            ):
                                continue

                            reference = operand[2]

                            if not isinstance(reference, str):
                                continue

                            categories = classify_api(reference)

                            if not categories:
                                continue

                            key = (
                                dex_file,
                                class_name,
                                method.get_name(),
                                method.get_descriptor(),
                                reference,
                                instruction.get_name(),
                            )

                            if key not in findings:
                                findings[key] = {
                                    "dex_file": dex_file,
                                    "class": class_name,
                                    "method": method.get_name(),
                                    "method_descriptor": method.get_descriptor(),
                                    "instruction": instruction.get_name(),
                                    "api": reference,
                                    "categories": categories,
                                    "occurrences": 0,
                                }

                            findings[key]["occurrences"] += 1

                            for category in categories:
                                category_occurrences[category] += 1

    unique_signatures = {
        item["api"] for item in findings.values()
    }

    return {
        "dex_analysis": {
            "dex_files_analyzed": dex_files,
            "classes_scanned": classes_scanned,
            "methods_scanned": methods_scanned,
            "methods_with_code": methods_with_code,
            "invoke_instructions_scanned": invoke_instructions,
            "unique_api_signatures": len(unique_signatures),
            "unique_call_sites": len(findings),
            "category_occurrences": dict(sorted(category_occurrences.items())),
            "findings": list(findings.values()),
        }
    }


def main():
    parser = argparse.ArgumentParser(
        description="Offline Android APK metadata and DEX API inspector"
    )
    parser.add_argument("apk", type=Path, help="Path to APK file")
    parser.add_argument("-o", "--output", type=Path, help="Optional JSON output path")
    args = parser.parse_args()

    if not args.apk.is_file():
        parser.error(f"APK file not found: {args.apk}")

    result = get_apk_info(args.apk)
    result.update(analyze_dex(args.apk))

    rendered = json.dumps(result, indent=2, ensure_ascii=False)

    print(rendered)

    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(rendered + "\n", encoding="utf-8")
        print(f"\nJSON saved to: {args.output}")


if __name__ == "__main__":
    main()
