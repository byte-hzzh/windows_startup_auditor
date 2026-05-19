# -*- coding: utf-8 -*-
"""Windows startup auditor GUI.

This is a read-only helper for inspecting programs that start at boot or logon.
It queries Windows startup commands, boot/logon scheduled tasks, and automatic
services, then adds a local heuristic explanation for ownership and disable
impact.
"""

from __future__ import annotations

import base64
import csv
import json
import os
import re
import shutil
import subprocess
import sys
import threading
import traceback
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from tkinter import BOTH, END, HORIZONTAL, LEFT, RIGHT, VERTICAL, X, Y, filedialog, messagebox
import tkinter as tk
from tkinter import ttk
from tkinter.scrolledtext import ScrolledText


APP_TITLE = "Windows 开机启动审计"


POWERSHELL_SCRIPT = r"""
$ErrorActionPreference = "Stop"
[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding $false
$OutputEncoding = New-Object System.Text.UTF8Encoding $false

$items = New-Object System.Collections.Generic.List[object]
$errors = New-Object System.Collections.Generic.List[string]
$startupApproval = @{}
$SkipScheduledTasks = $false

function Convert-StartupApprovedValue {
    param([byte[]]$Bytes)

    if ($null -eq $Bytes -or $Bytes.Length -eq 0) {
        return "未标记"
    }

    switch ($Bytes[0]) {
        2 { return "已启用" }
        6 { return "已启用" }
        3 { return "已禁用" }
        4 { return "已禁用" }
        default { return "未知($($Bytes[0]))" }
    }
}

function Add-StartupApprovalEntry {
    param(
        [string]$Scope,
        [string]$SubKey,
        [string]$Name,
        [byte[]]$Bytes,
        [string]$Path
    )

    if ([string]::IsNullOrWhiteSpace($Name)) {
        return
    }

    $status = Convert-StartupApprovedValue -Bytes $Bytes
    $value = [pscustomobject]@{
        Status = $status
        Source = "$Path\$Name"
    }

    $keys = @(
        "$Scope|$SubKey|$Name",
        "*|$SubKey|$Name"
    )

    foreach ($key in $keys) {
        $startupApproval[$key.ToLowerInvariant()] = $value
    }
}

function Read-StartupApprovalKey {
    param(
        [string]$Path,
        [string]$Scope,
        [string]$SubKey
    )

    try {
        if (-not (Test-Path $Path)) {
            return
        }

        $key = Get-Item $Path -ErrorAction Stop
        foreach ($name in $key.GetValueNames()) {
            $bytes = [byte[]]$key.GetValue($name)
            Add-StartupApprovalEntry -Scope $Scope -SubKey $SubKey -Name $name -Bytes $bytes -Path $Path
        }
    } catch {
        # Some loaded user hives are not readable by the current user. Ignore so
        # the GUI can still show the rest of the startup inventory.
    }
}

foreach ($subKey in @("Run", "Run32", "StartupFolder")) {
    Read-StartupApprovalKey `
        -Path "HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\$subKey" `
        -Scope "HKCU" `
        -SubKey $subKey
    Read-StartupApprovalKey `
        -Path "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\$subKey" `
        -Scope "HKLM" `
        -SubKey $subKey
    Read-StartupApprovalKey `
        -Path "HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\$subKey" `
        -Scope "HKLM" `
        -SubKey $subKey
}

try {
    Get-ChildItem Registry::HKEY_USERS -ErrorAction Stop | ForEach-Object {
        $sid = $_.PSChildName
        foreach ($subKey in @("Run", "Run32", "StartupFolder")) {
            Read-StartupApprovalKey `
                -Path "Registry::HKEY_USERS\$sid\Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\$subKey" `
                -Scope "HKU:$sid" `
                -SubKey $subKey
        }
    }
} catch {
    # HKEY_USERS enumeration can require elevated rights in restricted shells.
}

function Get-StartupApproval {
    param(
        [string]$Name,
        [string]$Location
    )

    $subKeys = @("Run", "Run32", "StartupFolder")
    if ($Location -match "Startup") {
        $subKeys = @("StartupFolder")
    } elseif ($Location -match "Run") {
        $subKeys = @("Run", "Run32")
    }

    $names = @($Name)
    if ($Name -and -not $Name.EndsWith(".lnk", [System.StringComparison]::OrdinalIgnoreCase)) {
        $names += "$Name.lnk"
    }

    $scopes = @("*")
    if ($Location -match "^HKLM") {
        $scopes = @("HKLM", "*")
    } elseif ($Location -match "^HKU\\([^\\]+)") {
        $scopes = @("HKU:$($Matches[1])", "HKCU", "*")
    } elseif ($Location -match "Common Startup") {
        $scopes = @("HKLM", "*")
    }

    foreach ($scope in $scopes) {
        foreach ($subKey in $subKeys) {
            foreach ($candidateName in $names) {
                $key = "$scope|$subKey|$candidateName".ToLowerInvariant()
                if ($startupApproval.ContainsKey($key)) {
                    return $startupApproval[$key]
                }
            }
        }
    }

    return [pscustomobject]@{
        Status = "未标记"
        Source = ""
    }
}

function Add-StartupItem {
    param(
        [string]$Kind,
        [string]$Name,
        [string]$State,
        [string]$StartupStatus,
        [string]$ApprovalSource,
        [string]$Source,
        [string]$Location,
        [string]$Command,
        [string]$User,
        [string]$TaskPath,
        [string]$ServiceName,
        [string]$StartMode,
        [string]$Trigger
    )

    $items.Add([pscustomobject]@{
        Kind        = $Kind
        Name        = $Name
        State       = $State
        StartupStatus = $StartupStatus
        ApprovalSource = $ApprovalSource
        Source      = $Source
        Location    = $Location
        Command     = $Command
        User        = $User
        TaskPath    = $TaskPath
        ServiceName = $ServiceName
        StartMode   = $StartMode
        Trigger     = $Trigger
    }) | Out-Null
}

try {
    Get-CimInstance Win32_StartupCommand -ErrorAction Stop | ForEach-Object {
        $approval = Get-StartupApproval -Name ([string]$_.Name) -Location ([string]$_.Location)
        Add-StartupItem `
            -Kind "登录启动项" `
            -Name ([string]$_.Name) `
            -State "" `
            -StartupStatus ([string]$approval.Status) `
            -ApprovalSource ([string]$approval.Source) `
            -Source "Win32_StartupCommand" `
            -Location ([string]$_.Location) `
            -Command ([string]$_.Command) `
            -User ([string]$_.User) `
            -TaskPath "" `
            -ServiceName "" `
            -StartMode "" `
            -Trigger "Logon"
    }
} catch {
    $errors.Add("Win32_StartupCommand: $($_.Exception.Message)") | Out-Null
}

if (-not $SkipScheduledTasks) {
try {
    Get-ScheduledTask -ErrorAction Stop | ForEach-Object {
        $task = $_
        $triggerNames = @()
        $bootOrLogon = $false

        @($task.Triggers) | ForEach-Object {
            if ($null -ne $_) {
                $triggerName = [string]$_.CimClass.CimClassName
                $triggerNames += $triggerName
                if ($triggerName -match "Boot|Logon") {
                    $bootOrLogon = $true
                }
            }
        }

        if ($bootOrLogon) {
            $actions = @($task.Actions | ForEach-Object {
                $execute = [string]$_.Execute
                $arguments = [string]$_.Arguments
                ($execute + " " + $arguments).Trim()
            })
            $startupStatus = "已启用"
            if ([string]$task.State -eq "Disabled") {
                $startupStatus = "已禁用"
            }

            Add-StartupItem `
                -Kind "计划任务" `
                -Name ([string]$task.TaskName) `
                -State ([string]$task.State) `
                -StartupStatus $startupStatus `
                -ApprovalSource "" `
                -Source "ScheduledTask" `
                -Location ([string]$task.TaskPath) `
                -Command ($actions -join "; ") `
                -User "" `
                -TaskPath ([string]$task.TaskPath) `
                -ServiceName "" `
                -StartMode "" `
                -Trigger ($triggerNames -join ", ")
        }
    }
} catch {
    $errors.Add("ScheduledTask: $($_.Exception.Message)") | Out-Null
}
}

try {
    Get-CimInstance Win32_Service -ErrorAction Stop |
        Where-Object { $_.StartMode -in @("Auto", "Disabled") } |
        ForEach-Object {
            $startupStatus = "自动启动"
            if ([string]$_.StartMode -eq "Disabled") {
                $startupStatus = "已禁用"
            }

            Add-StartupItem `
                -Kind "服务" `
                -Name ([string]$_.DisplayName) `
                -State ([string]$_.State) `
                -StartupStatus $startupStatus `
                -ApprovalSource "" `
                -Source "Win32_Service" `
                -Location ([string]$_.StartMode) `
                -Command ([string]$_.PathName) `
                -User ([string]$_.StartName) `
                -TaskPath "" `
                -ServiceName ([string]$_.Name) `
                -StartMode ([string]$_.StartMode) `
                -Trigger "Boot"
        }
} catch {
    $errors.Add("Win32_Service: $($_.Exception.Message)") | Out-Null
}

[pscustomobject]@{
    GeneratedAt = (Get-Date).ToString("s")
    Computer    = $env:COMPUTERNAME
    User        = "$env:USERDOMAIN\$env:USERNAME"
    Items       = @($items.ToArray())
    Errors      = @($errors.ToArray())
} | ConvertTo-Json -Depth 6
"""


SCHEDULED_TASKS_SCRIPT = r"""
$ErrorActionPreference = "Stop"
[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding $false
$OutputEncoding = New-Object System.Text.UTF8Encoding $false

$items = New-Object System.Collections.Generic.List[object]
$errors = New-Object System.Collections.Generic.List[string]

function Add-StartupItem {
    param(
        [string]$Kind,
        [string]$Name,
        [string]$State,
        [string]$StartupStatus,
        [string]$ApprovalSource,
        [string]$Source,
        [string]$Location,
        [string]$Command,
        [string]$User,
        [string]$TaskPath,
        [string]$ServiceName,
        [string]$StartMode,
        [string]$Trigger
    )

    $items.Add([pscustomobject]@{
        Kind        = $Kind
        Name        = $Name
        State       = $State
        StartupStatus = $StartupStatus
        ApprovalSource = $ApprovalSource
        Source      = $Source
        Location    = $Location
        Command     = $Command
        User        = $User
        TaskPath    = $TaskPath
        ServiceName = $ServiceName
        StartMode   = $StartMode
        Trigger     = $Trigger
    }) | Out-Null
}

try {
    Get-ScheduledTask -ErrorAction Stop | ForEach-Object {
        $task = $_
        $triggerNames = @()
        $bootOrLogon = $false

        @($task.Triggers) | ForEach-Object {
            if ($null -ne $_) {
                $triggerName = [string]$_.CimClass.CimClassName
                $triggerNames += $triggerName
                if ($triggerName -match "Boot|Logon") {
                    $bootOrLogon = $true
                }
            }
        }

        if ($bootOrLogon) {
            $actions = @($task.Actions | ForEach-Object {
                $execute = [string]$_.Execute
                $arguments = [string]$_.Arguments
                ($execute + " " + $arguments).Trim()
            })
            $startupStatus = "已启用"
            if ([string]$task.State -eq "Disabled") {
                $startupStatus = "已禁用"
            }

            Add-StartupItem `
                -Kind "计划任务" `
                -Name ([string]$task.TaskName) `
                -State ([string]$task.State) `
                -StartupStatus $startupStatus `
                -ApprovalSource "" `
                -Source "ScheduledTask" `
                -Location ([string]$task.TaskPath) `
                -Command ($actions -join "; ") `
                -User "" `
                -TaskPath ([string]$task.TaskPath) `
                -ServiceName "" `
                -StartMode "" `
                -Trigger ($triggerNames -join ", ")
        }
    }
} catch {
    $errors.Add("ScheduledTask: $($_.Exception.Message)") | Out-Null
}

[pscustomobject]@{
    GeneratedAt = (Get-Date).ToString("s")
    Computer    = $env:COMPUTERNAME
    User        = "$env:USERDOMAIN\$env:USERNAME"
    Items       = @($items.ToArray())
    Errors      = @($errors.ToArray())
} | ConvertTo-Json -Depth 6
"""


ACTION_SCRIPT = r"""
$ErrorActionPreference = "Stop"
[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding $false
$OutputEncoding = New-Object System.Text.UTF8Encoding $false

$payloadJson = [System.Text.Encoding]::UTF8.GetString([System.Convert]::FromBase64String("__PAYLOAD__"))
$payload = $payloadJson | ConvertFrom-Json
$enable = [bool]$payload.Enable

function Resolve-StartupApprovedTarget {
    param(
        [string]$ApprovalSource,
        [string]$Location,
        [string]$Name
    )

    if (-not [string]::IsNullOrWhiteSpace($ApprovalSource)) {
        $index = $ApprovalSource.LastIndexOf("\")
        if ($index -lt 1) {
            throw "StartupApproved 路径格式不正确：$ApprovalSource"
        }

        return [pscustomobject]@{
            Path = $ApprovalSource.Substring(0, $index)
            Name = $ApprovalSource.Substring($index + 1)
        }
    }

    $subKey = "Run"
    $valueName = $Name
    if ($Location -match "Startup") {
        $subKey = "StartupFolder"
        if (-not $valueName.EndsWith(".lnk", [System.StringComparison]::OrdinalIgnoreCase)) {
            $valueName = "$valueName.lnk"
        }
    }

    $path = "HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\$subKey"
    if ($Location -match "^HKLM" -or $Location -match "Common Startup") {
        $path = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\$subKey"
    } elseif ($Location -match "^HKU\\([^\\]+)") {
        $sid = $Matches[1]
        $path = "Registry::HKEY_USERS\$sid\Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\$subKey"
    }

    return [pscustomobject]@{
        Path = $path
        Name = $valueName
    }
}

function Set-StartupApproved {
    param(
        [string]$ApprovalSource,
        [string]$Location,
        [string]$Name,
        [bool]$Enable
    )

    $target = Resolve-StartupApprovedTarget -ApprovalSource $ApprovalSource -Location $Location -Name $Name
    $firstByte = 3
    if ($Enable) {
        $firstByte = 2
    }
    $bytes = [byte[]]($firstByte, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0)

    if (-not (Test-Path $target.Path)) {
        New-Item -Path $target.Path -Force | Out-Null
    }

    $existing = Get-ItemProperty -Path $target.Path -Name $target.Name -ErrorAction SilentlyContinue
    if ($null -eq $existing) {
        New-ItemProperty -Path $target.Path -Name $target.Name -PropertyType Binary -Value $bytes -Force | Out-Null
    } else {
        Set-ItemProperty -Path $target.Path -Name $target.Name -Value $bytes
    }

    return "$($target.Path)\$($target.Name)"
}

try {
    $kind = [string]$payload.Kind
    $actionText = "禁用"
    if ($enable) {
        $actionText = "启用"
    }

    if ($kind -eq "登录启动项") {
        $target = Set-StartupApproved `
            -ApprovalSource ([string]$payload.ApprovalSource) `
            -Location ([string]$payload.Location) `
            -Name ([string]$payload.Name) `
            -Enable $enable
        $message = "$actionText 登录启动项：$($payload.Name) [$target]"
    } elseif ($kind -eq "计划任务") {
        if ($enable) {
            Enable-ScheduledTask -TaskPath ([string]$payload.TaskPath) -TaskName ([string]$payload.Name) | Out-Null
        } else {
            Disable-ScheduledTask -TaskPath ([string]$payload.TaskPath) -TaskName ([string]$payload.Name) | Out-Null
        }
        $message = "$actionText 计划任务：$($payload.TaskPath)$($payload.Name)"
    } elseif ($kind -eq "服务" -or $kind -eq "自动服务") {
        if ([string]::IsNullOrWhiteSpace([string]$payload.ServiceName)) {
            throw "缺少服务名，无法修改服务启动类型。"
        }

        $startupType = "Disabled"
        if ($enable) {
            $startupType = "Automatic"
        }
        Set-Service -Name ([string]$payload.ServiceName) -StartupType $startupType
        $message = "$actionText 服务启动类型：$($payload.ServiceName) -> $startupType"
    } else {
        throw "暂不支持此类型：$kind"
    }

    [pscustomobject]@{
        Success = $true
        Message = $message
    } | ConvertTo-Json -Depth 4
} catch {
    [pscustomobject]@{
        Success = $false
        Message = $_.Exception.Message
    } | ConvertTo-Json -Depth 4
}
"""


STOP_SERVICE_SCRIPT = r"""
$ErrorActionPreference = "Stop"
[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding $false
$OutputEncoding = New-Object System.Text.UTF8Encoding $false

$payloadJson = [System.Text.Encoding]::UTF8.GetString([System.Convert]::FromBase64String("__PAYLOAD__"))
$payload = $payloadJson | ConvertFrom-Json

try {
    $serviceName = [string]$payload.ServiceName
    if ([string]::IsNullOrWhiteSpace($serviceName)) {
        throw "缺少服务名，无法停止服务。"
    }
    Stop-Service -Name $serviceName -ErrorAction Stop
    [pscustomobject]@{
        Success = $true
        Message = "已停止服务：$serviceName"
    } | ConvertTo-Json -Depth 4
} catch {
    [pscustomobject]@{
        Success = $false
        Message = $_.Exception.Message
    } | ConvertTo-Json -Depth 4
}
"""


@dataclass(frozen=True)
class Rule:
    keywords: tuple[str, ...]
    owner: str
    purpose: str
    impact: str
    recommendation: str
    risk: str


RULES: tuple[Rule, ...] = (
    Rule(
        ("docker desktop", "docker\\docker"),
        "Docker Desktop",
        "容器、WSL 集成、开发环境后台组件。",
        "禁用后 Docker 不会随登录启动；需要容器、数据库、开发服务时要手动打开。",
        "不每天用容器开发时可以禁用登录自启动，保留服务通常更稳妥。",
        "低",
    ),
    Rule(
        ("chrome.exe", "googlechromeautolaunch", "google update", "googleupdater"),
        "Google Chrome / Google Update",
        "Chrome 后台预启动、浏览器更新或 Google 软件更新。",
        "禁用 Chrome 后台启动通常只影响启动速度和后台通知；禁用更新服务会影响安全更新。",
        "Chrome 自启动可禁用；Google 更新服务建议保留或改为手动检查。",
        "中",
    ),
    Rule(
        ("microsoftedgeupdate", "edgeupdate", "edge update"),
        "Microsoft Edge Update",
        "Microsoft Edge 浏览器更新服务。",
        "禁用后 Edge 安全更新和组件更新可能延迟，浏览器仍可手动使用。",
        "建议保留自动更新；只在明确需要控制更新节奏时改为手动。",
        "中",
    ),
    Rule(
        ("onedrive",),
        "Microsoft OneDrive",
        "云文件同步、后台登录启动和同步维护。",
        "禁用后文件不会自动同步，云端/本地状态可能延迟，需要手动打开 OneDrive。",
        "不用自动同步时可禁用登录启动，不建议禁用到无法手动同步。",
        "中",
    ),
    Rule(
        ("utools", "org.yuanli.utools"),
        "uTools",
        "快速启动器和插件平台。",
        "禁用后快捷唤起、插件和剪贴板等能力不会开机即用，需要手动启动。",
        "只影响便利性，可以按使用频率决定。",
        "低",
    ),
    Rule(
        ("everything",),
        "Everything",
        "本地文件索引和快速搜索服务。",
        "禁用后搜索索引不会常驻更新，首次打开或搜索体验会变慢。",
        "经常搜文件建议保留服务；只偶尔使用可禁用登录启动。",
        "低",
    ),
    Rule(
        ("cloudflare warp", "warp-svc", "cloudflare"),
        "Cloudflare WARP",
        "VPN / Zero Trust / DNS 安全代理。",
        "禁用后网络不再走 WARP，代理、内网访问、DNS 保护或分流规则可能失效。",
        "如果依赖 WARP 上网或访问公司网络，保留；否则可关闭自启动。",
        "中",
    ),
    Rule(
        ("v2rayn", "v2raynautorun"),
        "v2rayN",
        "代理客户端和代理核心启动入口。",
        "禁用后开机不会自动代理，浏览器、开发工具或 API 访问可能走直连。",
        "需要开机即代理则保留；否则可禁用计划任务。",
        "中",
    ),
    Rule(
        ("awesun",),
        "AweSun 向日葵远程控制",
        "远程桌面、无人值守连接或远程协助。",
        "禁用后别人不能开机后直接远控这台电脑，远程维护需要手动打开。",
        "不常用远控时建议禁用自启动以减少后台暴露面。",
        "中",
    ),
    Rule(
        ("huorong", "sysdiag", "hipsdaemon", "hipstray"),
        "火绒安全",
        "安全防护、托盘、后台防护服务。",
        "禁用服务会降低实时防护能力；只禁用托盘会影响状态提示和快捷入口。",
        "安全服务建议保留，托盘项可按个人偏好处理。",
        "高",
    ),
    Rule(
        ("securityhealth", "securityhealthsystray", "windows defender"),
        "Windows 安全中心",
        "Windows 安全状态托盘和系统安全提示。",
        "禁用后安全状态提醒可能消失，不代表安全功能全部关闭，但会降低可见性。",
        "建议保留。",
        "高",
    ),
    Rule(
        ("realtek", "rthd", "ravbg", "rtkaudio", "rtkngui"),
        "Realtek 音频驱动",
        "声卡驱动、音频控制面板、插孔检测和音效支持。",
        "禁用托盘通常影响较小；禁用服务可能导致音频控制、插孔检测或增强功能异常。",
        "服务建议保留；多个托盘项可谨慎减少。",
        "中",
    ),
    Rule(
        ("dolby", "dax3", "dax3api"),
        "Dolby 音效组件",
        "Dolby 音效增强、托盘和 API 服务。",
        "禁用后杜比音效、空间音频或厂商音频预设可能不可用。",
        "不需要音效增强可禁用托盘；服务是否禁用取决于是否使用 Dolby。",
        "中",
    ),
    Rule(
        ("nvidia", "nvcontainer", "nvnode", "nvprofile", "geforce"),
        "NVIDIA 显卡驱动组件",
        "显卡驱动容器、配置更新、控制面板和配置文件维护。",
        "禁用可能影响控制面板、游戏配置、驱动遥测或显卡相关后台功能；通常不影响基础显示。",
        "不建议批量禁用，最多处理更新/遥测类任务。",
        "中",
    ),
    Rule(
        ("office", "officec2r", "clicktorun", "sdxhelper", "actionsserver", "opushutil"),
        "Microsoft Office",
        "Office 更新、功能更新、后台推送和 Click-to-Run 维护。",
        "禁用后 Office 更新、功能部署和后台组件可能延迟。",
        "可禁用低价值推送任务，更新任务建议保留。",
        "中",
    ),
    Rule(
        ("wps", "kingsoft", "ksolaunch", "kmessagepushcenter"),
        "WPS Office",
        "WPS 更新、消息推送、插件唤醒。",
        "禁用后 WPS 更新或消息推送不会登录即运行，通常不影响手动使用 WPS。",
        "WPS 推送任务通常可以禁用，更新任务按需要保留。",
        "低",
    ),
    Rule(
        ("incredibuild",),
        "Incredibuild",
        "分布式编译 Agent、协调器、许可证和管理服务。",
        "禁用后分布式编译、远程加速和相关管理功能不可用，本地普通编译通常仍可运行。",
        "不用 Incredibuild 时可禁用整组服务；如果工作流依赖它则保留。",
        "中",
    ),
    Rule(
        ("intel", "jhi_service", "lms", "evteng", "regsrvc", "zeroconfigservice"),
        "Intel 驱动 / 管理引擎 / Wi-Fi 组件",
        "Intel 管理引擎、无线网卡事件、注册表和连接辅助服务。",
        "禁用可能影响无线网络稳定性、企业管理、驱动事件或硬件辅助功能。",
        "除非明确知道用途，否则建议保留。",
        "高",
    ),
    Rule(
        ("wslservice", "\\wsl\\wslservice", "windowssubsystemforlinux", "linux 的 windows 子系统"),
        "Windows Subsystem for Linux",
        "WSL 后台服务，支撑 Linux 发行版和相关开发环境。",
        "禁用后 WSL、Docker WSL 后端或 Linux 开发工具可能无法正常启动。",
        "使用 WSL/Docker 时保留；不用 WSL 可改为手动。",
        "中",
    ),
    Rule(
        ("bonjour", "mdnsresponder"),
        "Apple Bonjour",
        "局域网 mDNS 发现，常被 iTunes、打印机或部分开发工具使用。",
        "禁用后局域网设备自动发现、AirPrint 或部分软件发现服务可能失效。",
        "不用 Apple/局域网发现功能时可禁用。",
        "低",
    ),
    Rule(
        ("boc", "infoservice.boc", "infoserviceboc"),
        "中国银行网银安全组件",
        "网银控件、证书或交易安全辅助服务。",
        "禁用后网银登录、证书识别或交易控件可能无法使用。",
        "不常用网银可禁用，需要时再手动启用或重新安装。",
        "中",
    ),
    Rule(
        ("cmbc", "onkeyser_cmbc", "onkey service _cmbc"),
        "民生银行网银安全组件",
        "网银 UKey、证书或安全控件服务。",
        "禁用后相关银行 UKey 或网银控件可能不可用。",
        "按网银使用频率决定。",
        "中",
    ),
    Rule(
        ("pddcoreservice", "pddcore", "pinduoduo"),
        "PDD / 拼多多相关后台服务",
        "疑似拼多多相关核心服务或后台组件。",
        "禁用后相关客户端、上传、通知或后台能力可能不可用；对 Windows 系统一般无影响。",
        "建议先核实来源和签名；不需要相关软件时可禁用或卸载。",
        "需核实",
    ),
    Rule(
        ("androws", "aixiaobao", "xiaobaoservice", "tencent\\androws"),
        "腾讯 Androws / 应用宝安卓引擎",
        "腾讯安卓运行环境、应用宝或相关移动应用服务组件。",
        "禁用后相关安卓应用运行、投屏、同步或移动应用服务可能不可用。",
        "不用腾讯安卓引擎或应用宝时可禁用；保留前建议确认是否仍在使用。",
        "中",
    ),
    Rule(
        ("bartender", "seagull", "maestro.service", "printer maestro"),
        "BarTender / Seagull 打印组件",
        "标签打印、打印自动化和后台打印服务。",
        "禁用后标签打印自动化、打印任务监听或企业打印流程可能不可用。",
        "依赖标签打印时保留；不用时可改手动。",
        "中",
    ),
    Rule(
        ("hikiot", "hikvision", "stream media"),
        "海康 / Hikvision 流媒体组件",
        "摄像头、IoT 或流媒体服务。",
        "禁用后相关视频流、监控或设备访问可能不可用。",
        "不用摄像头/监控功能时可禁用。",
        "中",
    ),
    Rule(
        ("dtpweb",),
        "未知第三方 Web 控件服务",
        "路径显示为 SysWOW64 下的第三方服务，可能是网银、税务、签章或厂商控件。",
        "禁用后对应网页控件或业务系统可能不可用；对系统基础功能通常无影响。",
        "建议查看文件属性和签名后再决定。",
        "需核实",
    ),
)


SYSTEM_RULES: tuple[Rule, ...] = (
    Rule(
        ("\\microsoft\\windows\\textservicesframework", "msctfmonitor"),
        "Windows 文本服务",
        "输入法、语言栏和文本服务监视。",
        "禁用可能导致输入法、中文输入或文本服务异常。",
        "建议保留。",
        "高",
    ),
    Rule(
        ("\\microsoft\\windows\\certificate", "certificateservicesclient"),
        "Windows 证书服务客户端",
        "用户证书、证书注册或证书维护任务。",
        "禁用可能影响证书自动注册、网银/企业证书或安全通信。",
        "建议保留。",
        "高",
    ),
    Rule(
        ("\\microsoft\\windows\\languagecomponentsinstaller", "language"),
        "Windows 语言组件",
        "语言包和输入语言资源维护。",
        "禁用可能影响语言资源安装、同步或修复。",
        "建议保留。",
        "中",
    ),
    Rule(
        ("\\microsoft\\windows\\multimedia", "systemsoundsservice"),
        "Windows 多媒体组件",
        "系统声音和多媒体相关任务。",
        "禁用可能影响系统声音或多媒体初始化。",
        "一般保留。",
        "中",
    ),
    Rule(
        ("\\microsoft\\windows\\windows error reporting", "queuereporting"),
        "Windows 错误报告",
        "崩溃报告队列和错误诊断。",
        "禁用后系统少上传错误报告，但问题诊断信息可能减少。",
        "追求精简可禁用，排障机器建议保留。",
        "低",
    ),
    Rule(
        ("\\microsoft\\windows\\work folders", "work folders"),
        "Windows 工作文件夹",
        "企业 Work Folders 文件同步。",
        "禁用后企业工作文件夹不会自动同步。",
        "未使用企业工作文件夹时可禁用。",
        "低",
    ),
)


def normalize_text(*parts: object) -> str:
    return " ".join(str(part or "") for part in parts).lower()


def extract_exe_path(command: str) -> str:
    command = command or ""
    quoted = re.search(r'"([^"]+?\.exe)"', command, re.IGNORECASE)
    if quoted:
        return quoted.group(1)

    unquoted = re.search(r"([a-zA-Z]:\\.*?\.exe)", command, re.IGNORECASE)
    if not unquoted:
        return ""

    candidate = unquoted.group(1)
    suffix = candidate.lower().find(".exe")
    if suffix >= 0:
        return candidate[: suffix + 4]
    return candidate


def infer_owner_from_path(path: str) -> str:
    if not path:
        return ""

    parts = Path(path.replace("/", "\\")).parts
    lowered = [part.lower() for part in parts]
    for marker in ("program files", "program files (x86)", "programdata"):
        if marker in lowered:
            index = lowered.index(marker)
            if index + 1 < len(parts):
                return parts[index + 1]
    if "users" in lowered:
        appdata_parts = {"appdata", "local", "roaming", "programs"}
        useful = [part for part in parts if part.lower() not in appdata_parts]
        if useful:
            return useful[-2] if len(useful) >= 2 else useful[-1]
    return Path(path).stem


def analyze_item(raw: dict[str, object]) -> dict[str, str]:
    name = str(raw.get("Name") or "")
    kind = str(raw.get("Kind") or "")
    command = str(raw.get("Command") or "")
    location = str(raw.get("Location") or "")
    task_path = str(raw.get("TaskPath") or "")
    service_name = str(raw.get("ServiceName") or "")
    exe_path = extract_exe_path(command)
    haystack = normalize_text(name, command, location, task_path, service_name, exe_path)

    for rule in SYSTEM_RULES:
        if any(keyword in haystack for keyword in rule.keywords):
            return {
                "Owner": rule.owner,
                "Purpose": rule.purpose,
                "Impact": rule.impact,
                "Recommendation": rule.recommendation,
                "Risk": rule.risk,
                "ExePath": exe_path,
            }

    windows_system_paths = (
        "\\windows\\system32\\",
        "\\windows\\microsoft.net\\",
    )
    if (
        "\\microsoft\\windows\\" in haystack
        or command.lower().startswith("%windir%")
        or any(path in haystack for path in windows_system_paths)
    ):
        return {
            "Owner": "Windows 系统组件",
            "Purpose": "Windows 内置维护、设备、语言、安全或系统体验任务。",
            "Impact": "禁用可能影响系统维护、设备初始化、语言输入、安全提示或错误诊断。",
            "Recommendation": "除非明确知道该任务用途，否则建议保留。",
            "Risk": "高",
            "ExePath": exe_path,
        }

    for rule in RULES:
        if any(keyword in haystack for keyword in rule.keywords):
            return {
                "Owner": rule.owner,
                "Purpose": rule.purpose,
                "Impact": rule.impact,
                "Recommendation": rule.recommendation,
                "Risk": rule.risk,
                "ExePath": exe_path,
            }

    owner = infer_owner_from_path(exe_path) or infer_owner_from_path(command)
    if not owner:
        owner = "未知 / 需核实"

    if kind in ("服务", "自动服务"):
        impact = "禁用后对应后台服务不会开机启动，相关软件的后台监听、驱动辅助或自动更新可能失效。"
        recommendation = "先查看路径、发布者和是否正在运行；不确定时不要直接禁用。"
    elif kind == "计划任务":
        impact = "禁用后该计划任务不会在开机或登录时自动执行，通常影响更新、推送、同步或后台唤醒。"
        recommendation = "第三方更新/推送类任务可谨慎禁用；系统路径任务建议保留。"
    else:
        impact = "禁用后该程序不会登录即启动，需要手动打开，通常只影响便利性。"
        recommendation = "按使用频率决定；不认识的启动项先核实文件路径。"

    return {
        "Owner": owner,
        "Purpose": "未命中特定规则，根据启动来源和路径做通用判断。",
        "Impact": impact,
        "Recommendation": recommendation,
        "Risk": "需核实",
        "ExePath": exe_path,
    }


def find_powershell() -> str:
    for executable in ("pwsh.exe", "powershell.exe"):
        path = shutil.which(executable)
        if path:
            return path
    raise RuntimeError("未找到 pwsh.exe 或 powershell.exe")


def run_powershell_json(script: str) -> dict[str, object]:
    encoded = base64.b64encode(script.encode("utf-16le")).decode("ascii")
    completed = subprocess.run(
        [
            find_powershell(),
            "-NoProfile",
            "-ExecutionPolicy",
            "Bypass",
            "-EncodedCommand",
            encoded,
        ],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=90,
        creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
    )

    if completed.returncode != 0:
        stderr = completed.stderr.strip() or completed.stdout.strip()
        raise RuntimeError(stderr or f"PowerShell 查询失败，退出码 {completed.returncode}")

    output = completed.stdout.strip()
    if not output:
        raise RuntimeError("PowerShell 没有返回数据")

    return json.loads(output)


def enrich_startup_payload(payload: dict[str, object]) -> tuple[list[dict[str, object]], list[str], str]:
    raw_items = payload.get("Items") or []
    if isinstance(raw_items, dict):
        raw_items = [raw_items]

    errors = payload.get("Errors") or []
    if isinstance(errors, str):
        errors = [errors]

    generated_at = str(payload.get("GeneratedAt") or datetime.now().isoformat(timespec="seconds"))
    enriched: list[dict[str, object]] = []
    for raw in raw_items:
        if not isinstance(raw, dict):
            continue
        item = dict(raw)
        item.update(analyze_item(item))
        enriched.append(item)

    enriched.sort(
        key=lambda item: (
            str(item.get("Kind") or ""),
            str(item.get("Risk") or ""),
            str(item.get("Owner") or ""),
            str(item.get("Name") or ""),
        )
    )
    return enriched, [str(error) for error in errors], generated_at


def fetch_startup_items_with_script(script: str) -> tuple[list[dict[str, object]], list[str], str]:
    return enrich_startup_payload(run_powershell_json(script))


def fetch_startup_items() -> tuple[list[dict[str, object]], list[str], str]:
    return fetch_startup_items_with_script(POWERSHELL_SCRIPT)


def fetch_startup_items_fast() -> tuple[list[dict[str, object]], list[str], str]:
    fast_script = POWERSHELL_SCRIPT.replace("$SkipScheduledTasks = $false", "$SkipScheduledTasks = $true", 1)
    return fetch_startup_items_with_script(fast_script)


def fetch_scheduled_task_items() -> tuple[list[dict[str, object]], list[str], str]:
    return fetch_startup_items_with_script(SCHEDULED_TASKS_SCRIPT)


def startup_approved_status(byte_values: bytes | None) -> str:
    if not byte_values:
        return "未标记"
    first = byte_values[0]
    if first in (2, 6):
        return "已启用"
    if first in (3, 4):
        return "已禁用"
    return f"未知({first})"


def fetch_startup_items_quick() -> tuple[list[dict[str, object]], list[str], str]:
    """Fast registry-based snapshot used to populate the UI before PowerShell finishes."""

    if os.name != "nt":
        return [], ["quick scan only supports Windows"], datetime.now().isoformat(timespec="seconds")

    import winreg

    errors: list[str] = []
    items: list[dict[str, object]] = []
    approval: dict[tuple[str, str, str], tuple[str, str]] = {}

    def read_approval(root: object, root_name: str, subkey: str, registry_path: str) -> None:
        try:
            with winreg.OpenKey(root, registry_path) as key:
                index = 0
                while True:
                    try:
                        name, value, _value_type = winreg.EnumValue(key, index)
                    except OSError:
                        break
                    status = startup_approved_status(bytes(value) if isinstance(value, bytes) else None)
                    source = f"{root_name}\\{registry_path}\\{name}"
                    approval[(root_name, subkey, name.lower())] = (status, source)
                    approval[("*", subkey, name.lower())] = (status, source)
                    index += 1
        except OSError:
            return

    approval_base = r"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved"
    for subkey in ("Run", "Run32", "StartupFolder"):
        read_approval(winreg.HKEY_CURRENT_USER, "HKCU", subkey, rf"{approval_base}\{subkey}")
        read_approval(winreg.HKEY_LOCAL_MACHINE, "HKLM", subkey, rf"{approval_base}\{subkey}")
        read_approval(winreg.HKEY_LOCAL_MACHINE, "HKLM", subkey, rf"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\{subkey}")

    def lookup_approval(scope: str, subkey: str, name: str) -> tuple[str, str]:
        names = [name]
        if subkey == "StartupFolder" and not name.lower().endswith(".lnk"):
            names.append(f"{name}.lnk")
        for candidate_scope in (scope, "*"):
            for candidate_name in names:
                found = approval.get((candidate_scope, subkey, candidate_name.lower()))
                if found:
                    return found
        return "未标记", ""

    def add_item(raw: dict[str, object]) -> None:
        item = dict(raw)
        item.update(analyze_item(item))
        items.append(item)

    def read_run_key(root: object, scope: str, location: str, registry_path: str) -> None:
        try:
            with winreg.OpenKey(root, registry_path) as key:
                index = 0
                while True:
                    try:
                        name, command, _value_type = winreg.EnumValue(key, index)
                    except OSError:
                        break
                    status, source = lookup_approval(scope, "Run", name)
                    add_item(
                        {
                            "Kind": "登录启动项",
                            "Name": str(name),
                            "State": "",
                            "StartupStatus": status,
                            "ApprovalSource": source,
                            "Source": "Registry_Run",
                            "Location": location,
                            "Command": str(command),
                            "User": os.environ.get("USERNAME", ""),
                            "TaskPath": "",
                            "ServiceName": "",
                            "StartMode": "",
                            "Trigger": "Logon",
                        }
                    )
                    index += 1
        except OSError:
            return

    read_run_key(
        winreg.HKEY_CURRENT_USER,
        "HKCU",
        r"HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
    )
    read_run_key(
        winreg.HKEY_LOCAL_MACHINE,
        "HKLM",
        r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
    )
    read_run_key(
        winreg.HKEY_LOCAL_MACHINE,
        "HKLM",
        r"HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run",
        r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run",
    )

    startup_folders = (
        ("HKCU", "Startup", Path(os.environ.get("APPDATA", "")) / "Microsoft" / "Windows" / "Start Menu" / "Programs" / "Startup"),
        ("HKLM", "Common Startup", Path(os.environ.get("ProgramData", r"C:\ProgramData")) / "Microsoft" / "Windows" / "Start Menu" / "Programs" / "Startup"),
    )
    for scope, location, folder in startup_folders:
        if not folder.exists():
            continue
        try:
            for child in folder.iterdir():
                if not child.is_file():
                    continue
                status, source = lookup_approval(scope, "StartupFolder", child.name)
                add_item(
                    {
                        "Kind": "登录启动项",
                        "Name": child.stem,
                        "State": "",
                        "StartupStatus": status,
                        "ApprovalSource": source,
                        "Source": "StartupFolder",
                        "Location": location,
                        "Command": str(child),
                        "User": os.environ.get("USERNAME", ""),
                        "TaskPath": "",
                        "ServiceName": "",
                        "StartMode": "",
                        "Trigger": "Logon",
                    }
                )
        except OSError as exc:
            errors.append(f"StartupFolder {folder}: {exc}")

    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SYSTEM\CurrentControlSet\Services") as services:
            index = 0
            while True:
                try:
                    service_name = winreg.EnumKey(services, index)
                except OSError:
                    break
                index += 1
                try:
                    with winreg.OpenKey(services, service_name) as service_key:
                        start_mode_number = winreg.QueryValueEx(service_key, "Start")[0]
                        if start_mode_number not in (2, 4):
                            continue
                        try:
                            service_type = int(winreg.QueryValueEx(service_key, "Type")[0])
                        except OSError:
                            service_type = 0
                        if not (service_type & 0x10 or service_type & 0x20):
                            continue
                        try:
                            display_name = str(winreg.QueryValueEx(service_key, "DisplayName")[0])
                        except OSError:
                            display_name = service_name
                        try:
                            image_path = str(winreg.QueryValueEx(service_key, "ImagePath")[0])
                        except OSError:
                            image_path = ""
                        try:
                            user = str(winreg.QueryValueEx(service_key, "ObjectName")[0])
                        except OSError:
                            user = ""
                except OSError:
                    continue

                start_mode = "Auto" if start_mode_number == 2 else "Disabled"
                add_item(
                    {
                        "Kind": "服务",
                        "Name": display_name,
                        "State": "Unknown",
                        "StartupStatus": "自动启动" if start_mode == "Auto" else "已禁用",
                        "ApprovalSource": "",
                        "Source": "Registry_Service",
                        "Location": start_mode,
                        "Command": os.path.expandvars(image_path),
                        "User": user,
                        "TaskPath": "",
                        "ServiceName": service_name,
                        "StartMode": start_mode,
                        "Trigger": "Boot",
                    }
                )
    except OSError as exc:
        errors.append(f"Registry services: {exc}")

    items.sort(
        key=lambda item: (
            str(item.get("Kind") or ""),
            str(item.get("Risk") or ""),
            str(item.get("Owner") or ""),
            str(item.get("Name") or ""),
        )
    )
    return items, errors, datetime.now().isoformat(timespec="seconds")


def run_startup_action(item: dict[str, object], enable: bool) -> str:
    payload = {
        "Enable": enable,
        "Kind": item.get("Kind") or "",
        "Name": item.get("Name") or "",
        "TaskPath": item.get("TaskPath") or "",
        "ServiceName": item.get("ServiceName") or "",
        "Location": item.get("Location") or "",
        "ApprovalSource": item.get("ApprovalSource") or "",
    }
    payload_b64 = base64.b64encode(json.dumps(payload, ensure_ascii=False).encode("utf-8")).decode("ascii")
    script = ACTION_SCRIPT.replace("__PAYLOAD__", payload_b64)
    result = run_powershell_json(script)
    if not result.get("Success"):
        raise RuntimeError(str(result.get("Message") or "操作失败"))
    return str(result.get("Message") or "操作完成")


def stop_service_action(item: dict[str, object]) -> str:
    payload = {
        "ServiceName": item.get("ServiceName") or "",
    }
    payload_b64 = base64.b64encode(json.dumps(payload, ensure_ascii=False).encode("utf-8")).decode("ascii")
    script = STOP_SERVICE_SCRIPT.replace("__PAYLOAD__", payload_b64)
    result = run_powershell_json(script)
    if not result.get("Success"):
        raise RuntimeError(str(result.get("Message") or "停止服务失败"))
    return str(result.get("Message") or "已停止服务")


class StartupAuditorApp(tk.Tk):
    def __init__(self) -> None:
        super().__init__()
        self.title(APP_TITLE)
        self.geometry("1280x780")
        self.minsize(980, 620)

        self.items: list[dict[str, object]] = []
        self.filtered_items: list[dict[str, object]] = []
        self.errors: list[str] = []
        self.generated_at = ""
        self.sort_column = "Kind"
        self.sort_reverse = False
        self.column_filters: dict[str, set[str]] = {}
        self.filter_dropdown: tk.Toplevel | None = None
        self.filter_dropdown_column: str | None = None

        self.search_var = tk.StringVar()
        self.status_var = tk.StringVar(value="准备就绪")
        self.summary_var = tk.StringVar(value="尚未扫描")
        self.action_buttons: list[ttk.Button] = []

        self._build_ui()
        self.after(200, self.refresh)

    def heading_text(self, column: str) -> str:
        suffix = " [*]" if column in self.column_filters else " [v]"
        return f"{self.heading_labels[column]}{suffix}"

    def update_headings(self) -> None:
        for column in self.columns:
            self.tree.heading(column, text=self.heading_text(column))

    def _build_ui(self) -> None:
        self.columnconfigure(0, weight=1)
        self.rowconfigure(2, weight=1)

        toolbar = ttk.Frame(self, padding=(10, 8, 10, 4))
        toolbar.grid(row=0, column=0, sticky="ew")
        toolbar.columnconfigure(4, weight=1)

        self.refresh_button = ttk.Button(toolbar, text="刷新扫描", command=self.refresh)
        self.refresh_button.grid(row=0, column=0, padx=(0, 8))

        self.export_button = ttk.Button(toolbar, text="导出 CSV", command=self.export_csv)
        self.export_button.grid(row=0, column=1, padx=(0, 8))

        self.clear_filter_button = ttk.Button(toolbar, text="清除筛选", command=self.reset_filters)
        self.clear_filter_button.grid(row=0, column=2, padx=(0, 16))

        ttk.Label(toolbar, text="搜索").grid(row=0, column=3, padx=(0, 4))
        search_entry = ttk.Entry(toolbar, textvariable=self.search_var)
        search_entry.grid(row=0, column=4, sticky="ew")
        ttk.Label(toolbar, text="点击表头排序；点表头右侧 [v] 筛选").grid(row=0, column=5, padx=(8, 0))

        self.search_var.trace_add("write", lambda *_: self.apply_filters())
        self.action_buttons = [self.refresh_button, self.export_button, self.clear_filter_button]

        summary = ttk.Frame(self, padding=(10, 0, 10, 6))
        summary.grid(row=1, column=0, sticky="ew")
        summary.columnconfigure(0, weight=1)
        ttk.Label(summary, textvariable=self.summary_var).grid(row=0, column=0, sticky="w")
        ttk.Label(
            summary,
            text="启用/禁用只改启动配置；禁用服务不会停止当前正在运行的服务。",
            foreground="#666666",
        ).grid(row=0, column=1, sticky="e")

        main = ttk.PanedWindow(self, orient=VERTICAL)
        main.grid(row=2, column=0, sticky="nsew", padx=10, pady=(0, 6))

        table_frame = ttk.Frame(main)
        table_frame.rowconfigure(0, weight=1)
        table_frame.columnconfigure(0, weight=1)
        main.add(table_frame, weight=4)

        self.columns = (
            "Kind",
            "Name",
            "Owner",
            "Risk",
            "StartupStatus",
            "State",
            "Purpose",
            "Impact",
            "Command",
        )
        self.heading_labels = {
            "Kind": "类型",
            "Name": "名称",
            "Owner": "服务于/所属程序",
            "Risk": "风险",
            "StartupStatus": "启用状态",
            "State": "运行/任务状态",
            "Purpose": "用途",
            "Impact": "禁用影响",
            "Command": "命令/路径",
        }
        widths = {
            "Kind": 90,
            "Name": 230,
            "Owner": 190,
            "Risk": 70,
            "StartupStatus": 90,
            "State": 90,
            "Purpose": 260,
            "Impact": 390,
            "Command": 520,
        }
        self.tree = ttk.Treeview(table_frame, columns=self.columns, show="headings", selectmode="extended")
        for column in self.columns:
            self.tree.heading(column, text=self.heading_text(column))
            self.tree.column(column, width=widths[column], minwidth=60, stretch=True)

        y_scroll = ttk.Scrollbar(table_frame, orient=VERTICAL, command=self.tree.yview)
        x_scroll = ttk.Scrollbar(table_frame, orient=HORIZONTAL, command=self.tree.xview)
        self.tree.configure(yscrollcommand=y_scroll.set, xscrollcommand=x_scroll.set)
        self.tree.grid(row=0, column=0, sticky="nsew")
        y_scroll.grid(row=0, column=1, sticky="ns")
        x_scroll.grid(row=1, column=0, sticky="ew")
        self.tree.bind("<<TreeviewSelect>>", lambda _event: self.show_selected_detail())
        self.tree.bind("<Button-1>", self.handle_tree_left_click)
        self.tree.bind("<Button-3>", self.show_context_menu)

        self.context_menu = tk.Menu(self, tearoff=0)

        detail_frame = ttk.LabelFrame(main, text="选中项详情", padding=(8, 6, 8, 8))
        detail_frame.rowconfigure(0, weight=1)
        detail_frame.columnconfigure(0, weight=1)
        main.add(detail_frame, weight=2)

        self.detail_text = ScrolledText(detail_frame, height=10, wrap="word", font=("Microsoft YaHei UI", 10))
        self.detail_text.grid(row=0, column=0, sticky="nsew")
        self.detail_text.configure(state="disabled")

        status = ttk.Frame(self, padding=(10, 0, 10, 8))
        status.grid(row=3, column=0, sticky="ew")
        status.columnconfigure(0, weight=1)
        ttk.Label(status, textvariable=self.status_var).grid(row=0, column=0, sticky="w")

    def refresh(self) -> None:
        self.refresh_button.configure(state="disabled")
        self.status_var.set("正在扫描启动项、计划任务和服务...")
        self.summary_var.set("扫描中...")

        def worker() -> None:
            try:
                items, errors, generated_at = fetch_startup_items()
                self.after(0, lambda: self._refresh_done(items, errors, generated_at, None))
            except Exception as exc:  # pragma: no cover - surfaced in GUI
                details = traceback.format_exc()
                self.after(0, lambda: self._refresh_done([], [], "", (exc, details)))

        threading.Thread(target=worker, daemon=True).start()

    def _refresh_done(
        self,
        items: list[dict[str, object]],
        errors: list[str],
        generated_at: str,
        failure: tuple[BaseException, str] | None,
    ) -> None:
        self.refresh_button.configure(state="normal")
        if failure:
            exc, details = failure
            self.status_var.set(f"扫描失败：{exc}")
            messagebox.showerror("扫描失败", f"{exc}\n\n{details}")
            return

        self.items = items
        self.errors = errors
        self.generated_at = generated_at
        self.update_filter_options()
        self.apply_filters()
        warning = f"；查询警告 {len(errors)} 条" if errors else ""
        self.status_var.set(f"扫描完成：{generated_at}{warning}")

    def update_filter_options(self) -> None:
        for column in list(self.column_filters):
            values = {self.cell_value(item, column) for item in self.items}
            self.column_filters[column].intersection_update(values)
            if self.column_filters[column] == values:
                self.column_filters.pop(column, None)
        self.update_headings()

    def cell_value(self, item: dict[str, object], column: str) -> str:
        return str(item.get(column) or "")

    def item_matches_filters(self, item: dict[str, object], skip_column: str | None = None) -> bool:
        for column, allowed_values in self.column_filters.items():
            if column == skip_column:
                continue
            if self.cell_value(item, column) not in allowed_values:
                return False
        return True

    def values_for_filter(self, column: str) -> list[str]:
        values = {
            self.cell_value(item, column)
            for item in self.items
            if self.item_matches_filters(item, skip_column=column)
        }
        return sorted(values, key=lambda value: (value == "", value.lower()))

    def column_from_event(self, event: tk.Event) -> str | None:
        column_id = self.tree.identify_column(event.x)
        if not column_id.startswith("#"):
            return None
        try:
            index = int(column_id[1:]) - 1
        except ValueError:
            return None
        if index < 0 or index >= len(self.columns):
            return None
        return self.columns[index]

    def column_bounds(self, column: str) -> tuple[int, int, int]:
        for item_id in self.tree.get_children(""):
            bbox = self.tree.bbox(item_id, column)
            if bbox:
                return bbox[0], bbox[2], bbox[1]

        x = 0
        for candidate in self.columns:
            width = int(self.tree.column(candidate, "width"))
            if candidate == column:
                return x, width, 24
            x += width
        return 0, 120, 24

    def is_filter_click(self, event: tk.Event, column: str) -> bool:
        x, width, _row_y = self.column_bounds(column)
        return event.x >= x + max(width - 34, 0)

    def handle_tree_left_click(self, event: tk.Event) -> str | None:
        region = self.tree.identify_region(event.x, event.y)
        if region == "separator":
            return None
        if region != "heading":
            return None

        column = self.column_from_event(event)
        if not column:
            return "break"

        if self.is_filter_click(event, column):
            self.open_column_filter(column)
        else:
            self.close_filter_dropdown()
            self.sort_by(column)
        return "break"

    def close_filter_dropdown(self) -> None:
        dropdown = self.filter_dropdown
        self.filter_dropdown = None
        self.filter_dropdown_column = None
        if dropdown is not None:
            try:
                if dropdown.winfo_exists():
                    dropdown.destroy()
            except tk.TclError:
                pass

    def open_column_filter(self, column: str) -> None:
        values = self.values_for_filter(column)
        if not values:
            messagebox.showinfo("筛选", "当前没有可筛选的值。")
            return

        if (
            self.filter_dropdown is not None
            and self.filter_dropdown.winfo_exists()
            and self.filter_dropdown_column == column
        ):
            self.close_filter_dropdown()
            return

        self.close_filter_dropdown()
        active_values = self.column_filters.get(column)
        popup = tk.Toplevel(self)
        popup.transient(self)
        popup.overrideredirect(True)
        popup.configure(borderwidth=1, relief="solid")
        self.filter_dropdown = popup
        self.filter_dropdown_column = column

        column_x, column_width, first_row_y = self.column_bounds(column)
        width = max(320, min(560, column_width + 160))
        height = 420
        root_x = self.tree.winfo_rootx() + max(column_x, 0)
        root_y = self.tree.winfo_rooty() + max(first_row_y, 24)
        popup.geometry(f"{width}x{height}+{root_x}+{root_y}")

        header = ttk.Frame(popup, padding=(10, 10, 10, 4))
        header.pack(fill=X)
        ttk.Label(header, text=f"{self.heading_labels[column]} 筛选").pack(side=LEFT)
        ttk.Button(header, text="x", width=3, command=self.close_filter_dropdown).pack(side=RIGHT)

        list_frame = ttk.Frame(popup, padding=(10, 4, 10, 4))
        list_frame.pack(fill=BOTH, expand=True)
        list_frame.rowconfigure(0, weight=1)
        list_frame.columnconfigure(0, weight=1)

        canvas = tk.Canvas(list_frame, highlightthickness=0)
        scrollbar = ttk.Scrollbar(list_frame, orient=VERTICAL, command=canvas.yview)
        inner = ttk.Frame(canvas)
        inner.bind("<Configure>", lambda _event: canvas.configure(scrollregion=canvas.bbox("all")))
        canvas.create_window((0, 0), window=inner, anchor="nw")
        canvas.configure(yscrollcommand=scrollbar.set)
        canvas.grid(row=0, column=0, sticky="nsew")
        scrollbar.grid(row=0, column=1, sticky="ns")

        variables: dict[str, tk.BooleanVar] = {}
        for value in values:
            selected = value in active_values if active_values is not None else True
            variable = tk.BooleanVar(value=selected)
            variables[value] = variable
            display = value if value else "(空)"
            ttk.Checkbutton(inner, text=display, variable=variable).pack(anchor="w", fill=X, pady=1)

        buttons = ttk.Frame(popup, padding=(10, 6, 10, 10))
        buttons.pack(fill=X)

        def set_all(selected: bool) -> None:
            for variable in variables.values():
                variable.set(selected)

        def apply_filter() -> None:
            selected_values = {value for value, variable in variables.items() if variable.get()}
            if selected_values == set(values):
                self.column_filters.pop(column, None)
            else:
                self.column_filters[column] = selected_values
            self.update_headings()
            self.apply_filters()
            self.close_filter_dropdown()

        def clear_column_filter() -> None:
            self.column_filters.pop(column, None)
            self.update_headings()
            self.apply_filters()
            self.close_filter_dropdown()

        ttk.Button(buttons, text="全选", command=lambda: set_all(True)).pack(side=LEFT, padx=(0, 6))
        ttk.Button(buttons, text="清空", command=lambda: set_all(False)).pack(side=LEFT, padx=(0, 6))
        ttk.Button(buttons, text="清除此列", command=clear_column_filter).pack(side=LEFT, padx=(0, 6))
        ttk.Button(buttons, text="取消", command=self.close_filter_dropdown).pack(side=RIGHT)
        ttk.Button(buttons, text="应用", command=apply_filter).pack(side=RIGHT, padx=(0, 6))
        popup.bind("<Escape>", lambda _event: self.close_filter_dropdown())
        popup.bind(
            "<Destroy>",
            lambda event: self._filter_dropdown_destroyed(event, popup),
        )
        popup.focus_force()

    def _filter_dropdown_destroyed(self, event: tk.Event, popup: tk.Toplevel) -> None:
        if event.widget is popup and self.filter_dropdown is popup:
            self.filter_dropdown = None
            self.filter_dropdown_column = None

    def apply_filters(self) -> None:
        query = self.search_var.get().strip().lower()

        def visible(item: dict[str, object]) -> bool:
            if not self.item_matches_filters(item):
                return False
            if not query:
                return True
            searchable = normalize_text(
                item.get("Name"),
                item.get("Owner"),
                item.get("Purpose"),
                item.get("Impact"),
                item.get("Command"),
                item.get("Location"),
                item.get("ServiceName"),
            )
            return query in searchable

        self.filtered_items = [item for item in self.items if visible(item)]
        self.filtered_items.sort(
            key=lambda item: str(item.get(self.sort_column) or "").lower(),
            reverse=self.sort_reverse,
        )
        self.populate_table()
        self.update_summary()

    def reset_filters(self) -> None:
        self.search_var.set("")
        self.column_filters.clear()
        self.update_headings()
        self.apply_filters()

    def populate_table(self) -> None:
        self.tree.delete(*self.tree.get_children())
        for index, item in enumerate(self.filtered_items):
            self.tree.insert(
                "",
                END,
                iid=str(index),
                values=(
                    item.get("Kind", ""),
                    item.get("Name", ""),
                    item.get("Owner", ""),
                    item.get("Risk", ""),
                    item.get("StartupStatus", ""),
                    item.get("State", ""),
                    item.get("Purpose", ""),
                    item.get("Impact", ""),
                    item.get("Command", ""),
                ),
            )
        self.clear_detail()

    def update_summary(self) -> None:
        counts: dict[str, int] = {}
        risk_counts: dict[str, int] = {}
        for item in self.items:
            counts[str(item.get("Kind") or "未知")] = counts.get(str(item.get("Kind") or "未知"), 0) + 1
            risk_counts[str(item.get("Risk") or "未知")] = risk_counts.get(str(item.get("Risk") or "未知"), 0) + 1

        summary = (
            f"共 {len(self.items)} 项，当前显示 {len(self.filtered_items)} 项"
            f" | 登录启动项 {counts.get('登录启动项', 0)}"
            f" | 计划任务 {counts.get('计划任务', 0)}"
            f" | 服务 {counts.get('服务', 0)}"
            f" | 高风险不建议动 {risk_counts.get('高', 0)}"
            f" | 需核实 {risk_counts.get('需核实', 0)}"
        )
        self.summary_var.set(summary)

    def sort_by(self, column: str) -> None:
        if self.sort_column == column:
            self.sort_reverse = not self.sort_reverse
        else:
            self.sort_column = column
            self.sort_reverse = False
        self.apply_filters()

    def selected_item(self) -> dict[str, object] | None:
        selection = self.tree.selection()
        if not selection:
            return None
        index = int(selection[0])
        if index < 0 or index >= len(self.filtered_items):
            return None
        return self.filtered_items[index]

    def selected_items(self) -> list[dict[str, object]]:
        items: list[dict[str, object]] = []
        for iid in self.tree.selection():
            index = int(iid)
            if 0 <= index < len(self.filtered_items):
                items.append(self.filtered_items[index])
        return items

    def set_action_buttons_state(self, state: str) -> None:
        for button in self.action_buttons:
            button.configure(state=state)

    def show_context_menu(self, event: tk.Event) -> None:
        row = self.tree.identify_row(event.y)
        if not row:
            return

        if row not in self.tree.selection():
            self.tree.selection_set(row)
            self.tree.focus(row)

        selected_count = len(self.selected_items())
        self.context_menu.delete(0, END)
        self.context_menu.add_command(
            label=f"启用选中 ({selected_count})",
            command=lambda: self.perform_action(True),
        )
        self.context_menu.add_command(
            label=f"禁用选中 ({selected_count})",
            command=lambda: self.perform_action(False),
        )
        self.context_menu.add_separator()
        self.context_menu.add_command(label="复制详情", command=self.copy_selected)
        self.context_menu.tk_popup(event.x_root, event.y_root)

    def perform_action(self, enable: bool) -> None:
        items = self.selected_items()
        if not items:
            messagebox.showinfo("启用/禁用", "请先选择一个或多个项目。")
            return

        action_text = "启用" if enable else "禁用"
        names = "\n".join(f"- {item.get('Name', '')} [{item.get('Kind', '')}]" for item in items[:8])
        if len(items) > 8:
            names += f"\n... 另有 {len(items) - 8} 项"

        service_note = "\n\n服务项只会修改启动类型；如果服务当前正在运行，本工具不会停止它。"
        if not messagebox.askyesno(
            f"确认{action_text}",
            f"确定要{action_text}以下 {len(items)} 项吗？\n\n{names}{service_note}",
        ):
            return

        risky = [
            item
            for item in items
            if str(item.get("Risk") or "") == "高" or str(item.get("Owner") or "") == "Windows 系统组件"
        ]
        if risky and not messagebox.askyesno(
            "高风险确认",
            f"选中项里有 {len(risky)} 个高风险或 Windows 系统组件。\n\n"
            f"修改这类项目可能影响系统启动、网络、输入法、安全、音频或设备功能。\n\n"
            f"仍然继续{action_text}吗？",
        ):
            return

        self.set_action_buttons_state("disabled")
        self.status_var.set(f"正在{action_text} {len(items)} 项...")

        def worker() -> None:
            successes: list[str] = []
            failures: list[str] = []
            for item in items:
                name = str(item.get("Name") or "")
                try:
                    successes.append(run_startup_action(item, enable))
                except Exception as exc:  # pragma: no cover - surfaced in GUI
                    failures.append(f"{name}: {exc}")
            self.after(0, lambda: self._action_done(action_text, successes, failures))

        threading.Thread(target=worker, daemon=True).start()

    def _action_done(self, action_text: str, successes: list[str], failures: list[str]) -> None:
        self.set_action_buttons_state("normal")
        summary = f"{action_text}完成：成功 {len(successes)} 项，失败 {len(failures)} 项。"
        self.status_var.set(summary)

        if failures:
            details = "\n".join(failures[:12])
            if len(failures) > 12:
                details += f"\n... 另有 {len(failures) - 12} 条失败"
            messagebox.showwarning("部分操作失败", f"{summary}\n\n{details}")
        else:
            messagebox.showinfo("操作完成", summary)

        if successes:
            self.refresh()

    def show_selected_detail(self) -> None:
        item = self.selected_item()
        if not item:
            self.clear_detail()
            return

        lines = [
            f"名称：{item.get('Name', '')}",
            f"类型：{item.get('Kind', '')}",
            f"所属程序：{item.get('Owner', '')}",
            f"用途：{item.get('Purpose', '')}",
            f"禁用影响：{item.get('Impact', '')}",
            f"建议：{item.get('Recommendation', '')}",
            f"风险：{item.get('Risk', '')}",
            f"启用状态：{item.get('StartupStatus', '')}",
            f"运行/任务状态：{item.get('State', '')}",
            f"启动来源：{item.get('Source', '')}",
            f"任务管理器状态来源：{item.get('ApprovalSource', '')}",
            f"位置：{item.get('Location', '')}",
            f"触发：{item.get('Trigger', '')}",
            f"运行账号：{item.get('User', '')}",
            f"服务名：{item.get('ServiceName', '')}",
            f"可执行文件：{item.get('ExePath', '')}",
            "",
            "命令/路径：",
            str(item.get("Command") or ""),
        ]

        if self.errors:
            lines.extend(["", "查询警告：", *self.errors])

        self.set_detail("\n".join(lines))

    def clear_detail(self) -> None:
        self.set_detail("选择上方一项查看详细归属、用途和禁用影响。")

    def set_detail(self, text: str) -> None:
        self.detail_text.configure(state="normal")
        self.detail_text.delete("1.0", END)
        self.detail_text.insert("1.0", text)
        self.detail_text.configure(state="disabled")

    def export_csv(self) -> None:
        if not self.filtered_items:
            messagebox.showinfo("导出 CSV", "当前没有可导出的项目。")
            return

        default_name = f"windows_startup_audit_{datetime.now().strftime('%Y%m%d_%H%M%S')}.csv"
        path = filedialog.asksaveasfilename(
            title="导出 CSV",
            defaultextension=".csv",
            initialfile=default_name,
            filetypes=(("CSV 文件", "*.csv"), ("所有文件", "*.*")),
        )
        if not path:
            return

        fields = [
            "Kind",
            "Name",
            "Owner",
            "Purpose",
            "Impact",
            "Recommendation",
            "Risk",
            "StartupStatus",
            "State",
            "ApprovalSource",
            "Source",
            "Location",
            "Trigger",
            "User",
            "ServiceName",
            "StartMode",
            "ExePath",
            "Command",
        ]
        with open(path, "w", newline="", encoding="utf-8-sig") as file:
            writer = csv.DictWriter(file, fieldnames=fields, extrasaction="ignore")
            writer.writeheader()
            for item in self.filtered_items:
                writer.writerow(item)

        self.status_var.set(f"已导出：{path}")
        messagebox.showinfo("导出完成", f"已导出 {len(self.filtered_items)} 项到：\n{path}")

    def copy_selected(self) -> None:
        item = self.selected_item()
        if not item:
            messagebox.showinfo("复制选中详情", "请先选择一项。")
            return
        self.show_selected_detail()
        text = self.detail_text.get("1.0", END).strip()
        self.clipboard_clear()
        self.clipboard_append(text)
        self.status_var.set("已复制选中项详情。")


def main() -> int:
    if os.name != "nt":
        print("这个工具只支持 Windows。")
        return 1

    app = StartupAuditorApp()
    app.mainloop()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
