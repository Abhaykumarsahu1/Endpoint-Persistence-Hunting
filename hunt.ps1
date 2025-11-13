# --- Initialization ---
$totalThreatScore = 0
Write-Host "--- Starting Advanced Persistence Scan ---" -ForegroundColor Magenta

# --- Section 1: Scanning Registry Run Keys ---
Write-Host ""
Write-Host "--- [Phase 1] Scanning Registry Run Keys ---" -ForegroundColor Cyan
$PathsToCheck = @(
    "HKCU:\Software\Microsoft\Windows\CurrentVersion\Run",
    "HKLM:\Software\Microsoft\Windows\CurrentVersion\Run",
    "HKCU:\Software\Microsoft\Windows\CurrentVersion\RunOnce",
    "HKLM:\Software\Microsoft\Windows\CurrentVersion\RunOnce"
)
foreach ($Path in $PathsToCheck) {
    if (Test-Path $Path) {
        Write-Host "[+] Checking: $Path" -ForegroundColor Yellow
        $Properties = Get-ItemProperty -Path $Path
        if ($Properties.PSObject.Properties.Count -gt 0) { $Properties }
        else { Write-Host "    -> No entries found." -ForegroundColor Green }
    }
}
Write-Host "--- Registry Scan Complete ---" -ForegroundColor Cyan

# --- Section 2: Scanning for Scheduled Tasks ---
Write-Host ""
Write-Host "--- [Phase 2] Analyzing Scheduled Tasks ---" -ForegroundColor Cyan
try {
    # Added -ErrorAction Stop to ensure failure jumps to catch block
    $allTasks = Get-ScheduledTask -ErrorAction Stop
    foreach ($task in $allTasks) {
        # Whitelist Microsoft tasks AND the known OneDrive task
        if ($task.TaskPath -like "\Microsoft\*" -or $task.TaskName -like "OneDrive*") { continue }

        $action = $task.Actions.Execute
        if ($task.Author -like "") {
            Write-Host "[!] Found: Task with no author `($($task.TaskName)`) - Threat Score +2" -ForegroundColor Yellow
            $totalThreatScore += 2
        }
        if ($action -like "*\Users\*") {
            # Refined Check: Ignore OneDrive paths explicitly in this check too
            if ($action -notlike "*\Microsoft\OneDrive\*") {
                Write-Host "[!] Found: Task runs from user directory `($($task.TaskName)`) - Threat Score +4" -ForegroundColor Red
                $totalThreatScore += 4
            }
        }
        if ($action -like "*powershell* -enc*") {
            Write-Host "[!] Found: Task uses encoded PowerShell `($($task.TaskName)`) - Threat Score +5" -ForegroundColor Red
            $totalThreatScore += 5
        }
    }
} catch {
     Write-Host "[X] ERROR: Could not retrieve Scheduled Tasks. Error: $($_.Exception.Message)" -ForegroundColor Red
}
Write-Host "--- Task Analysis Complete ---" -ForegroundColor Cyan

# --- Section 3: Scanning for Services ---
Write-Host ""
Write-Host "--- [Phase 3] Analyzing Windows Services ---" -ForegroundColor Cyan
try {
    # Added -ErrorAction Stop
    $allServices = Get-CimInstance -ClassName Win32_Service -ErrorAction Stop
    foreach ($service in $allServices) {
        $servicePath = $service.PathName
        if ($servicePath -like "C:\Windows*" -or [string]::IsNullOrWhiteSpace($servicePath)) { continue }

        $exePath = $null
        if ($servicePath -match '"([^"]+\.(exe|dll))"') { $exePath = $matches[1] }
        elseif ($servicePath -match '^([^ ]+\.(exe|dll))') { $exePath = $matches[1] }
        elseif ($servicePath -match '^([^ ]+)') {$exePath = $matches[1]}

        if ([string]::IsNullOrWhiteSpace($service.Description)) {
            Write-Host "[!] Found: Service with no description `($($service.Name)`) - Threat Score +2" -ForegroundColor Yellow
            $totalThreatScore += 2
        }
        if ($servicePath -like "*\Users\*") {
            Write-Host "[!] Found: Service runs from user directory `($($service.Name)`) - Threat Score +4" -ForegroundColor Red
            $totalThreatScore += 4
        }

        if ($exePath -and (Test-Path $exePath -PathType Leaf)) {
            try {
                # Added -ErrorAction Stop
                $signature = Get-AuthenticodeSignature -FilePath $exePath -ErrorAction Stop
                if ($signature.Status -ne 'Valid') {
                    Write-Host "[!] Found: Service executable is not signed `($($service.Name)`) - Threat Score +3" -ForegroundColor Yellow
                    $totalThreatScore += 3
                }
            } catch {
                 Write-Host "[?] Warning: Could not get signature for service '$($service.Name)' path '$exePath'. Error: $($_.Exception.Message)" -ForegroundColor Gray
            }
        } elseif ($exePath) {
             # Write-Host "[?] Info: Path extracted for service '$($service.Name)' ('$exePath') is not a file. Skipping signature check." -ForegroundColor Gray
        }
    }
} catch {
    Write-Host "[X] ERROR: Could not retrieve Windows Services. Error: $($_.Exception.Message)" -ForegroundColor Red
}
Write-Host "--- Service Analysis Complete ---" -ForegroundColor Cyan

# --- Section 4: Scanning for WMI Persistence ---
Write-Host ""
Write-Host "--- [Phase 4] Analyzing WMI Subscriptions ---" -ForegroundColor Cyan
try {
    # Added -ErrorAction SilentlyContinue as WMI can be fragile
    $subscriptions = Get-CimInstance -Namespace root/subscription -ClassName __FilterToConsumerBinding -ErrorAction SilentlyContinue
    if ($subscriptions) {
        foreach ($sub in $subscriptions) {
            try {
                # Added -ErrorAction Stop
                $consumer = Get-CimInstance -Namespace root/subscription -Query "SELECT * FROM __EventConsumer WHERE __RELPATH = '$($sub.Consumer)'" -ErrorAction Stop
                if ($consumer.CommandLineTemplate) {
                    Write-Host "[!] Found: Suspicious WMI Consumer `($($consumer.Name)`) - Threat Score +7" -ForegroundColor Red
                    $totalThreatScore += 7
                }
            } catch {
                 Write-Host "[?] Warning: Could not analyze WMI subscription consumer '$($sub.Consumer)'. Error: $($_.Exception.Message)" -ForegroundColor Gray
            }
        }
    } else {
        Write-Host "-> No WMI subscriptions found." -ForegroundColor Green
    }
} catch {
     Write-Host "[X] ERROR: Could not retrieve WMI subscriptions. Error: $($_.Exception.Message)" -ForegroundColor Red
}
Write-Host "--- WMI Analysis Complete ---" -ForegroundColor Cyan

# --- Final Report ---
Write-Host ""
Write-Host "--- FINAL THREAT ASSESSMENT ---" -ForegroundColor Magenta
Write-Host "Total Threat Score: $totalThreatScore"
if ($totalThreatScore -eq 0) { Write-Host "Verdict: System appears clean." -ForegroundColor Green }
elseif ($totalThreatScore -le 4) { Write-Host "Verdict: Low threat detected. Manual review recommended." -ForegroundColor Yellow }
elseif ($totalThreatScore -le 9) { Write-Host "Verdict: Medium threat detected. Investigation required." -ForegroundColor DarkYellow }
else { Write-Host "Verdict: CRITICAL threat detected. Immediate action required." -ForegroundColor Red }