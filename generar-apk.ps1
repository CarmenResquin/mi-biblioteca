# Genera la APK de Mi Biblioteca y la deja en esta carpeta como MiBiblioteca.apk
# Uso (en la terminal de VS Code, dentro de la carpeta ReadingJournal):
#   powershell -ExecutionPolicy Bypass -File .\generar-apk.ps1

$ErrorActionPreference = 'Stop'
Set-Location $PSScriptRoot

# Java 21 instalado en el equipo (el Java 8 del sistema es demasiado antiguo)
$env:JAVA_HOME = 'C:\Program Files\Java\jdk-21'
# Usar los certificados de Windows (necesario porque Avast revisa las conexiones seguras)
$tls = '-Djavax.net.ssl.trustStore=NONE -Djavax.net.ssl.trustStoreType=Windows-ROOT'
$env:GRADLE_OPTS = $tls
$env:JAVA_OPTS = $tls

Write-Host '1/3 Copiando la app al proyecto Android...' -ForegroundColor Cyan
npx cap sync android
if ($LASTEXITCODE -ne 0) { throw 'Falló "cap sync"' }

Write-Host '2/3 Compilando la APK (puede tardar unos minutos)...' -ForegroundColor Cyan
Push-Location android
.\gradlew.bat assembleDebug "-Dorg.gradle.jvmargs=-Xmx1536m $tls"
$code = $LASTEXITCODE
Pop-Location
if ($code -ne 0) { throw 'Falló la compilación' }

Write-Host '3/3 Copiando la APK...' -ForegroundColor Cyan
Copy-Item 'android\app\build\outputs\apk\debug\app-debug.apk' 'MiBiblioteca.apk' -Force
Write-Host "Listo: $(Join-Path $PSScriptRoot 'MiBiblioteca.apk')" -ForegroundColor Green
