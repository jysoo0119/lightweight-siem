param(
    [Parameter(ValueFromRemainingArguments=$true)]
    [String[]]$Args
)

if (Get-Command mvn -ErrorAction SilentlyContinue) {
    & mvn $Args
    exit $LASTEXITCODE
}

$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Definition
$MavenVersion = '3.9.4'
$MavenDir = Join-Path $ScriptDir ".mvn\apache-maven-$MavenVersion"
$MavenBin = Join-Path $MavenDir 'bin\mvn.cmd'

if (-not (Test-Path $MavenBin)) {
    Write-Host "Maven not found. Downloading Apache Maven $MavenVersion..."
    $DistUrl = 'https://archive.apache.org/dist/maven/maven-3/3.9.4/binaries/apache-maven-3.9.4-bin.zip'
    $ZipPath = Join-Path $ScriptDir 'maven.zip'
    try {
        Invoke-WebRequest -Uri $DistUrl -OutFile $ZipPath -UseBasicParsing -ErrorAction Stop
        if (Test-Path $ZipPath) {
            Expand-Archive -LiteralPath $ZipPath -DestinationPath (Join-Path $ScriptDir '.mvn') -Force
            Remove-Item $ZipPath -Force
        } else {
            Write-Error "Failed to download Maven archive."
            exit 1
        }
    } catch {
        Write-Error "Error downloading or extracting Maven: $_"
        exit 1
    }
}

& $MavenBin $Args
exit $LASTEXITCODE
