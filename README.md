# Android License System

Backend: Vercel Node.js 20 functions, Turso/libSQL and Firebase Cloud Messaging HTTP v1.

## Important behavior and limits

- The server stores only SHA-256 hashes of license keys.
- The app calls `/api/validate` when opened and after a `check_now` push. It does not poll.
- FCM delivery is best-effort. A 3–4 second suspension response cannot be guaranteed when a phone is offline, Doze-restricted, force-stopped, or has background execution restrictions.
- Android may prevent an app from launching a full-screen Activity from the background. The service therefore posts a notification; tapping it opens the maintenance countdown. In the foreground, the service also broadcasts the maintenance event for the app to display.
- Offline cached validation is a convenience, not proof of current server status. The sample Android manager permits at most six hours offline and only until the last known server expiry. A key suspended while the device is offline cannot be detected until connectivity returns.
- CORS headers are intentionally omitted and OPTIONS/origin-bearing requests are rejected. Native Android and CLI clients do not need CORS. Do not expose admin credentials in the app.

## 1. Create Turso database

1. Create an account at https://turso.tech/.
2. Create a database in the dashboard or with the Turso CLI.
3. Create a database auth token.
4. Copy the database URL and token.
5. On a computer with Node.js 20 installed, clone this repository and run:

```bash
npm install
TURSO_DATABASE_URL="libsql://..." TURSO_AUTH_TOKEN="..." npm run init-db
```

The script creates the tables and indexes, including `rate_limits`.

## 2. Firebase setup

1. Create a Firebase project at https://console.firebase.google.com/.
2. Add an Android app using the exact Android application ID.
3. Download `google-services.json`.
4. Enable Firebase Cloud Messaging.
5. In Google Cloud Console, enable the Firebase Cloud Messaging API for the same project.
6. Create a service account with permission to send Firebase Cloud Messaging messages. Download its JSON key.
7. Store the entire service-account JSON as the Vercel environment variable `FIREBASE_SERVICE_ACCOUNT`. Preserve newlines in the `private_key` value as JSON escaped `\n`.
8. Never put the service-account JSON in the Android app or Git repository.

## 3. Vercel setup

1. Import the GitHub repository into https://vercel.com/.
2. Use Node.js 20.
3. Add these Production (and Preview if needed) environment variables:
   - `TURSO_DATABASE_URL`
   - `TURSO_AUTH_TOKEN`
   - `ADMIN_TOKEN`
   - `FIREBASE_SERVICE_ACCOUNT`
   - `API_BASE_URL`
4. `ADMIN_TOKEN` should be a long random secret, ideally at least 32 random bytes encoded as hex.
5. Deploy. Every GitHub push to the connected branch will trigger deployment.
6. Run the database initialization script once from your computer. Do not run schema initialization on every request.

## 4. Test API

Health:

```bash
curl https://YOUR-APP.vercel.app/api/health
```

Register a device:

```bash
curl -X POST https://YOUR-APP.vercel.app/api/register \
  -H "Content-Type: application/json" \
  -d '{"device_id":"test-device-0001","fcm_token":"REPLACE_WITH_REAL_FCM_TOKEN","app_version":1}'
```

Validate a key:

```bash
curl -X POST https://YOUR-APP.vercel.app/api/validate \
  -H "Content-Type: application/json" \
  -d '{"key":"XXXX-XXXX-XXXX-XXXX","device_id":"test-device-0001","app_version":1}'
```

Create keys from your computer:

```bash
export API_BASE_URL="https://YOUR-APP.vercel.app"
export ADMIN_TOKEN="YOUR_ADMIN_TOKEN"
node scripts/admin-cli.js create --plan 24h --duration 86400 --count 5
```

The raw keys are returned once. Save them securely. The server does not retain plaintext keys.

Suspend, activate or delete:

```bash
node scripts/admin-cli.js suspend XXXX-XXXX-XXXX-XXXX
node scripts/admin-cli.js activate XXXX-XXXX-XXXX-XXXX
node scripts/admin-cli.js delete XXXX-XXXX-XXXX-XXXX
```

Enable global maintenance:

```bash
node scripts/admin-cli.js maintenance global --enabled true --seconds 9 --message "Maintenance in progress"
```

Enable maintenance for version 1:

```bash
node scripts/admin-cli.js maintenance version --version 1 --enabled true --seconds 9 --message "Version 1 maintenance"
```

End maintenance:

```bash
node scripts/admin-cli.js maintenance end --scope global
node scripts/admin-cli.js maintenance end --scope 1
```

## 5. API behavior

Public:
- `POST /api/register`
- `POST /api/validate`
- `GET /api/health`

Admin (Bearer token required):
- `POST /api/admin/keys/create`
- `POST /api/admin/keys/suspend`
- `POST /api/admin/keys/activate`
- `POST /api/admin/keys/delete`
- `POST /api/admin/maintenance/global`
- `POST /api/admin/maintenance/version`
- `POST /api/admin/maintenance/end`

The validate endpoint checks invalid, suspended, activation/device binding, expiry, global maintenance, version maintenance and minimum app version in the requested order.

## 6. Android / Sketchware Pro

The Java source files are under `android/`. They use package `com.nxcybeer.sfy`; change that package declaration to the exact application ID if your Sketchware project differs.

1. Open the Sketchware Pro project.
2. Add each Java file under the project's Java source package, keeping its class name. The precise menu label varies between Sketchware Pro builds: **VERIFY IN SKETCHWARE PRO**.
3. Set `LicenseManager.API_BASE_URL` to the deployed Vercel URL and set `LicenseManager.APP_VERSION_CODE` to your actual integer version code.
4. Save the entered license key with `LicenseManager.setLicenseKey(context, key)`.
5. Call `LicenseManager.validate(context, callback)` from the app's opening Activity. Do not call it on the UI thread; the class performs network work on a background thread.
6. Add Firebase to the Sketchware project. The exact built-in Firebase setup UI differs by version: **VERIFY IN SKETCHWARE PRO**.
7. Put `google-services.json` in the Android app module root (the location expected by the Gradle Firebase Google Services plugin). Do not put it in the Java package.
8. Add Firebase Messaging dependency `com.google.firebase:firebase-messaging:24.1.0`. Whether Sketchware Pro accepts this exact Gradle dependency through its dependency manager must be checked: **VERIFY IN SKETCHWARE PRO**.
9. Add these permissions in the manifest editor:
   - `android.permission.INTERNET`
   - `android.permission.POST_NOTIFICATIONS`
10. Register the messaging service inside `<application>`:

```xml
<service
    android:name="com.nxcybeer.sfy.AppMessagingService"
    android:exported="false">
    <intent-filter>
        <action android:name="com.google.firebase.MESSAGING_EVENT" />
    </intent-filter>
</service>
```

11. Register `MaintenanceActivity`:

```xml
<activity
    android:name="com.nxcybeer.sfy.MaintenanceActivity"
    android:exported="false"
    android:excludeFromRecents="true" />
```

12. Register `LicenseBlockedActivity`:

```xml
<activity
    android:name="com.nxcybeer.sfy.LicenseBlockedActivity"
    android:exported="false"
    android:excludeFromRecents="true" />
```

13. On Android 13+, request `POST_NOTIFICATIONS` at runtime before expecting notifications to appear. **VERIFY IN SKETCHWARE PRO** for the exact permission-request blocks/API.
14. Call `LicenseManager.registerFcmToken(context, token)` after Firebase token retrieval. `AppMessagingService.onNewToken` also registers token refreshes.
15. Add a foreground receiver in your main Activity for action `com.nxcybeer.sfy.MAINTENANCE_EVENT` if you want to open the countdown immediately while the app is visible. Background delivery displays a notification; tapping it opens the maintenance screen.

## 7. Testing checklist

1. Create a key with 60-second duration, activate it, wait for expiry, and confirm the app blocks on its next validation.
2. Suspend a key and measure push-to-block time. 3–4 seconds is a target only, not an FCM guarantee.
3. Delete a key and confirm the device is blocked after `check_now` is received and validated.
4. Enable version maintenance for version 1 and confirm the countdown appears and closes the maintenance screen after 9 seconds when the Activity is active.
5. Disable internet after a successful validation and confirm the sample's bounded offline cache works, but never beyond expiry or six hours from the last successful online validation.
