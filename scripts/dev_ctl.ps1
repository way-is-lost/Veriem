param(
    [Parameter(Position = 0)]
    [ValidateSet("start", "stop", "status")]
    [string]$Action = "status"
)

$ErrorActionPreference = "Stop"
$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$LocalDir = Join-Path $RepoRoot ".local"
$PgData = Join-Path $LocalDir "pgdata"
$NginxConf = Join-Path $LocalDir "nginx\nginx.conf"
$NginxPid = Join-Path $LocalDir "nginx\nginx.pid"
$BackendDir = Join-Path $RepoRoot "backend"
$PythonBin = Join-Path $BackendDir ".venv\Scripts\python.exe"
$ApiPidFile = Join-Path $LocalDir "uvicorn.pid"
$NginxBin = "C:\nginx\nginx.exe"

switch ($Action) {
    "start" {
        if (-not (Test-Path (Join-Path $PgData "postmaster.pid"))) {
            pg_ctl -D $PgData -l (Join-Path $PgData "postgres_start.log") -w start | Out-Null
        }
        if (-not (Test-Path $ApiPidFile)) {
            $proc = Start-Process -FilePath $PythonBin -ArgumentList "-m", "uvicorn", "app.main:app", "--host", "127.0.0.1", "--port", "8000" -WorkingDirectory $BackendDir -PassThru -WindowStyle Hidden
            $proc.Id | Out-File -FilePath $ApiPidFile -Encoding ascii
        }
        & $PythonBin (Join-Path $RepoRoot "scripts\render_nginx_conf.py")
        if (-not (Test-Path $NginxPid)) {
            Start-Process -FilePath $NginxBin -ArgumentList "-p", (Join-Path $LocalDir "nginx"), "-c", $NginxConf -WindowStyle Hidden
        }
        Write-Output "Varmint services started: https://localhost:8443"
    }
    "stop" {
        if (Test-Path $NginxPid) {
            & $NginxBin -p (Join-Path $LocalDir "nginx") -c $NginxConf -s quit
        }
        if (Test-Path $ApiPidFile) {
            $apid = Get-Content $ApiPidFile -ErrorAction SilentlyContinue
            if ($apid) { Stop-Process -Id ([int]$apid) -ErrorAction SilentlyContinue }
            Remove-Item $ApiPidFile -ErrorAction SilentlyContinue
        }
        if (Test-Path (Join-Path $PgData "postmaster.pid")) {
            pg_ctl -D $PgData -m fast stop | Out-Null
        }
        Write-Output "Varmint services stopped."
    }
    "status" {
        Write-Output ("PostgreSQL running: " + (Test-Path (Join-Path $PgData "postmaster.pid")))
        Write-Output ("FastAPI PID file:   " + (Test-Path $ApiPidFile))
        Write-Output ("Nginx PID file:     " + (Test-Path $NginxPid))
    }
}
