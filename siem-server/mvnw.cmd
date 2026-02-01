@echo off
rem Lightweight Maven wrapper for Windows: uses system mvn if available,
rem otherwise downloads Apache Maven 3.9.4 into .mvn and runs it.

setlocal enableextensions enabledelayedexpansion

where mvn >nul 2>&1
if %ERRORLEVEL%==0 (
  mvn %*
  exit /b %ERRORLEVEL%
)

set SCRIPT_DIR=%~dp0
set MAVEN_VERSION=3.9.4
set MAVEN_DIR=%SCRIPT_DIR%.mvn\apache-maven-%MAVEN_VERSION%

if not exist "%MAVEN_DIR%\bin\mvn.cmd" (
  echo Maven not found on PATH.
  echo Downloading Apache Maven %MAVEN_VERSION% (this requires internet)...
  powershell -NoProfile -Command "
    $url='https://archive.apache.org/dist/maven/maven-3/3.9.4/binaries/apache-maven-3.9.4-bin.zip';
    $out=Join-Path -Path '%SCRIPT_DIR%' -ChildPath 'maven.zip';
    Invoke-WebRequest -Uri $url -OutFile $out -UseBasicParsing;
    if (Test-Path $out) { Expand-Archive -LiteralPath $out -DestinationPath '%SCRIPT_DIR%.mvn' -Force; Remove-Item $out -Force }
  " || (echo Failed to download Maven & exit /b 1)
)

"%MAVEN_DIR%\bin\mvn.cmd" %*
