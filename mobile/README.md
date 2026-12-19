# TraceSutra Android Companion Application

React Native (Expo) Android companion app connected directly to the TraceSutra FastAPI backend (Phases 1–10).

## Technology Stack

- React Native (`0.88.2`) + Expo (`~58.1.4`)
- React Navigation (Bottom Tabs + Native Stack)
- Axios (Bearer token interceptors, timeout, safe `GET` retry, upload progress)
- `expo-secure-store` (Android Keystore-backed JWT token storage; never AsyncStorage for tokens)
- `expo-document-picker`, `expo-file-system`, `expo-sharing`, `expo-linear-gradient`
- `lucide-react-native`

## Configuring Backend URL for Android Emulator vs. Physical Devices

Android devices cannot reach your computer via `localhost` or `127.0.0.1` because loopback points to the phone/emulator itself.

### 1. Android Emulator
Use Android's host alias:
```env
EXPO_PUBLIC_API_BASE_URL=http://10.0.2.2:8000/api
```

### 2. Physical Android Device (Same Wi-Fi LAN)
1. Find your PC's Wi-Fi IPv4 address on Windows (`ipconfig` -> e.g. `192.168.1.100`).
2. Start the FastAPI backend bound to all interfaces:
   ```powershell
   cd backend
   .venv\Scripts\python.exe -m uvicorn app.main:app --host 0.0.0.0 --port 8000
   ```
3. Ensure Windows Defender Firewall permits inbound TCP port `8000` on your Private/Wi-Fi profile.
4. Either set `mobile/.env`:
   ```env
   EXPO_PUBLIC_API_BASE_URL=http://192.168.1.100:8000/api
   ```
   **or** open **Backend Server Connection** directly inside the mobile **Login** or **Profile & Settings** screen and enter `http://192.168.1.100:8000/api`.

### 3. Production
Always configure an `https://` endpoint in production (`https://api.yourdomain.example/api`).

## Running & Building

```powershell
cd mobile
npm install
npx expo start --android
```

To generate a native Android project and build a debug APK locally (requires Android SDK + JDK):
```powershell
cd mobile
npx expo prebuild --platform android --clean
cd android
.\gradlew.bat assembleDebug
```
The debug APK output is produced at `mobile/android/app/build/outputs/apk/debug/app-debug.apk`.
