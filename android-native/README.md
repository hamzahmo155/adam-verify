# ADAM Native Android Bridge

This module is the Android-side Consumer execution layer for ADAM v3.9.

## Contract

Node/Agent Core -> `http://127.0.0.1:8765` -> Native Android APIs.

The bridge is loopback-only and requires `Authorization: Bearer <token>` for
every endpoint except `/health`. Start the bridge from the app, copy the token
shown in its status screen, and set it as `ANDROID_BRIDGE_TOKEN` in the
on-device ADAM runtime.

ADB is intentionally not a runtime dependency.

## Implemented endpoints

- `GET /health`
- `GET /screen/state`
- `GET /contacts/resolve?query=...`
- `GET /phone/call?number=...`
- `GET /phone/status`
- `GET /phone/end`
- `GET /voice/start?language=ar-SA`
- `GET /voice/stop`
- `GET /voice/status`
- `GET /voice/speak?text=...&language=ar-SA`
- `POST /input/tap`, `/input/swipe`, `/input/text`
- `POST /navigation/back`, `/navigation/home`, `/navigation/recent`
- `POST /app/launch`
- `POST /clipboard/set`, `GET /clipboard/get`
- `POST /device/volume`

Unsupported endpoints return an explicit JSON error instead of silently
claiming success. This is intentional: actions must be implemented and
verified on Android before the agent can use them.

## Required user setup

1. Install the APK through Android Studio/Gradle.
2. Grant Contacts, Phone and Microphone permissions.
3. Enable **ADAM Native Bridge** in Android Accessibility settings.
4. Start the native bridge foreground service.
5. Verify `/health` and `/screen/state` from the local device.

## Real-call gate

The following are separate acceptance tests:

A. contact resolution
B. call placement
C. call state detection
D. call termination
E. microphone/STT
F. TTS
G. remote-party conversation audio path

A-E can be validated without pretending that TTS is audible to the remote party. G requires a device/telephony architecture that permits uplink audio injection; the prototype does not claim that ordinary Android APIs provide this automatically.
