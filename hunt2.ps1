# --- Initialization ---
$totalThreatScore = 0
$multiplier = 1.5 # Define the High-Confidence Multiplier
Write-Host "--- Starting Advanced Persistence Scan with Novelty Scoring ---" -ForegroundColor Magenta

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
        try {
            $Properties = Get-ItemProperty -Path $Path -ErrorAction Stop
            if ($null -ne $Properties -and $Properties.PSObject.Properties.Count -gt 0) {
                $Properties
            } else {
                Write-Host "    -> No entries found." -ForegroundColor Green
            }
        } catch {
             Write-Host "[X] ERROR: Could not read Registry path '$Path'. Error: $($_.Exception.Message)" -ForegroundColor Red
        }
    } else {
        Write-Host "[?] Warning: Registry path '$Path' does not exist." -ForegroundColor Gray
    }
}
Write-Host "--- Registry Scan Complete ---" -ForegroundColor Cyan

# --- Section 2: Scanning for Scheduled Tasks with Novelty Scoring ---
Write-Host ""
Write-Host "--- [Phase 2] Analyzing Scheduled Tasks ---" -ForegroundColor Cyan
try {
    $allTasks = Get-ScheduledTask -ErrorAction Stop
    foreach ($task in $allTasks) {
        # --- UPDATED WHITELIST ---
        # Whitelist Microsoft tasks, OneDrive, AND now Microsoft Edge Update tasks
        if ($task.TaskPath -like "\Microsoft\*" -or $task.TaskName -like "OneDrive*" -or $task.TaskName -like "MicrosoftEdgeUpdateTask*") {
            continue # Skip this task
        }

        $taskScore = 0
        $foundIndicators = 0
        $hasHighCriticalIndicator = $false
        $reasons = @() 

        $executable = $null
        $arguments = $null
        if ($null -ne $task.Actions -and $task.Actions.Count -gt 0) {
             $taskAction = $task.Actions[0]
             if ($taskAction.PSObject.Properties.Name -contains 'Execute') {
                $executable = $taskAction.Execute
             }
              if ($taskAction.PSObject.Properties.Name -contains 'Arguments') {
                $arguments = $taskAction.Arguments
             }
        }

        if ($null -eq $task.Author -or $task.Author -eq "" -or $task.Description -eq " ") {
            $taskScore += 2; $foundIndicators++; $reasons += "No Author/Blank Desc (+2)"
        }
        if ($null -ne $executable -and $executable -like "*\Users\*") {
            if ($executable -notlike "*\Microsoft\OneDrive\*") {
                 $taskScore += 4; $foundIndicators++; $reasons += "User Directory (+4)"
            }
        }
        if ($null -ne $arguments -and $arguments -like "*-enc*") {
            $taskScore += 5; $foundIndicators++; $hasHighCriticalIndicator = $true; $reasons += "Encoded PS (+5)"
        }

        $finalTaskScore = $taskScore 
        if ($foundIndicators -gt 1 -and $hasHighCriticalIndicator) {
            $finalTaskScore = [Math]::Round($taskScore * $multiplier, 1) 
            Write-Host "[!] Found Advanced Task `($($task.TaskName)`) - Base Score:$($taskScore), Multiplier Applied!" -ForegroundColor Red
            Write-Host "    -> Reasons: $($reasons -join ', ')"
            Write-Host "    -> Final Task Score: $finalTaskScore (Critical)" -ForegroundColor Red
        } elseif ($taskScore -gt 0) { 
             Write-Host "[!] Found Suspicious Task `($($task.TaskName)`) - Indicators Found." -ForegroundColor Yellow
             Write-Host "    -> Reasons: $($reasons -join ', ')"
             Write-Host "    -> Final Task Score: $finalTaskScore" -ForegroundColor Yellow 
        }

        $totalThreatScore += $finalTaskScore 
    } # End foreach task
} catch {
     Write-Host "[X] ERROR: Could not retrieve Scheduled Tasks. Error: $($_.Exception.Message)" -ForegroundColor Red
}
Write-Host "--- Task Analysis Complete ---" -ForegroundColor Cyan

# --- Section 3: Scanning for Services with Novelty Scoring ---
Write-Host ""
Write-Host "--- [Phase 3] Analyzing Windows Services ---" -ForegroundColor Cyan
try {
    $allServices = Get-CimInstance -ClassName Win32_Service -ErrorAction Stop
    foreach ($service in $allServices) {
        $servicePath = $service.PathName
        if ($servicePath -like "C:\Windows*" -or [string]::IsNullOrWhiteSpace($servicePath)) { continue }

        $serviceScore = 0
        $foundIndicators = 0
        $reasons = @()

        $exePath = $null
        if ($servicePath -match '("([^"]+)"|([^\s]+))\.(exe|dll)') { $exePath = $matches[1] }

        if ([string]::IsNullOrWhiteSpace($service.Description)) {
            $serviceScore += 2; $foundIndicators++; $reasons += "No Description (+2)"
        }
        if ($servicePath -like "*\Users\*") {
            $serviceScore += 4; $foundIndicators++; $reasons += "User Directory (+4)"
        }

        if ($null -ne $exePath -and (Test-Path $exePath -PathType Leaf)) {
            try {
                $signature = Get-AuthenticodeSignature -FilePath $exePath -ErrorAction Stop
                if ($signature.Status -ne 'Valid') {
                     $serviceScore += 3; $foundIndicators++; $reasons += "Not Signed (+3)"
                }
            } catch {
                 Write-Host "[?] Warning: Could not get signature for service '$($service.Name)' path '$exePath'. Error: $($_.Exception.Message)" -ForegroundColor Gray
            }
        }

        if ($serviceScore -gt 0) {
             Write-Host "[!] Found Suspicious Service `($($service.Name)`) - Indicators Found." -ForegroundColor Yellow
             Write-Host "    -> Reasons: $($reasons -join ', ')"
             Write-Host "    -> Final Service Score: $serviceScore" -ForegroundColor Yellow
        }
        $totalThreatScore += $serviceScore
    } # End foreach service
} catch {
    Write-Host "[X] ERROR: Could not retrieve Windows Services. Error: $($_.Exception.Message)" -ForegroundColor Red
}
Write-Host "--- Service Analysis Complete ---" -ForegroundColor Cyan

# --- Section 4: Scanning for WMI Persistence with Novelty Scoring ---
Write-Host ""
Write-Host "--- [Phase 4] Analyzing WMI Subscriptions ---" -ForegroundColor Cyan
try {
    $subscriptions = Get-CimInstance -Namespace root/subscription -ClassName __FilterToConsumerBinding -ErrorAction SilentlyContinue
    if ($null -ne $subscriptions) {
        foreach ($sub in $subscriptions) {
            $wmiScore = 0
            try {
                $consumerRelPath = $sub.Consumer
                if ($consumerRelPath -like "*__EventConsumer*") {
                    $consumer = Get-CimInstance -Namespace root/subscription -Query "SELECT * FROM __EventConsumer WHERE __RELPATH = '$consumerRelPath'" -ErrorAction Stop
                    if ($null -ne $consumer -and $consumer.PSObject.Properties['CommandLineTemplate'] -ne $null -and -not([string]::IsNullOrWhiteSpace($consumer.CommandLineTemplate))) {
                        $wmiScore += 7; 
                        Write-Host "[!] Found Suspicious WMI Consumer `($($consumer.Name)`) - Threat Score +7" -ForegroundColor Red
                        $totalThreatScore += $wmiScore 
                    }
                } else {
                     Write-Host "[?] Info: Skipping WMI binding with non-standard consumer path '$consumerRelPath'." -ForegroundColor Gray
                }
            } catch {
                 Write-Host "[?] Warning: Could not analyze WMI subscription consumer '$($sub.Consumer)'. Error: $($_.Exception.Message)" -ForegroundColor Gray
            }
        } # End foreach sub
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
$totalThreatScore = [Math]::Round($totalThreatScore, 1)
Write-Host "Total Threat Score: $totalThreatScore"
if ($totalThreatScore -eq 0) { Write-Host "Verdict: System appears clean." -ForegroundColor Green }
elseif ($totalThreatScore -le 4) { Write-Host "Verdict: Low threat detected. Manual review recommended." -ForegroundColor Yellow }
elseif ($totalThreatScore -le 9) { Write-Host "Verdict: Medium threat detected. Investigation required." -ForegroundColor DarkYellow }
else { Write-Host "Verdict: CRITICAL threat detected. Immediate action required." -ForegroundColor Red }
