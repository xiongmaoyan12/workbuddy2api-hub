Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing
$ErrorActionPreference = 'Continue'
$gw    = 'http://127.0.0.1:8788'
$state = Join-Path $PSScriptRoot 'accounts\claude-desktop-model.json'

function Get-Current {
  try { (Get-Content $state -Raw | ConvertFrom-Json).model } catch { '' }
}

$form = New-Object Windows.Forms.Form
$form.Text = 'Claude Desktop - choose upstream model'
$form.Size = New-Object Drawing.Size(430, 560)
$form.StartPosition = 'CenterScreen'
$form.TopMost = $true

$lbl = New-Object Windows.Forms.Label
$lbl.Text = 'The model the desktop app sends is rewritten to the selection below.'
$lbl.AutoSize = $false
$lbl.Dock = 'Top'
$lbl.Height = 44
$lbl.Padding = New-Object Windows.Forms.Padding(8,8,8,0)
$form.Controls.Add($lbl)

$panel = New-Object Windows.Forms.Panel
$panel.Dock = 'Bottom'
$panel.Height = 84
$form.Controls.Add($panel)

$list = New-Object Windows.Forms.ListBox
$list.Dock = 'Fill'
$list.Font = New-Object Drawing.Font('Consolas', 10)
$form.Controls.Add($list)

$btnApply = New-Object Windows.Forms.Button
$btnApply.Text = 'Apply'
$btnApply.SetBounds(8, 8, 120, 30)
$panel.Controls.Add($btnApply)

$btnClear = New-Object Windows.Forms.Button
$btnClear.Text = 'Clear override'
$btnClear.SetBounds(136, 8, 120, 30)
$panel.Controls.Add($btnClear)

$status = New-Object Windows.Forms.Label
$status.SetBounds(8, 46, 400, 24)
$status.Text = ''
$panel.Controls.Add($status)

$models = @()
try {
  $models = (Invoke-RestMethod ($gw + '/v1/models') -TimeoutSec 8).data | ForEach-Object { $_.id }
} catch {
  $status.Text = 'Gateway unreachable: ' + $_.Exception.Message
}

$cur = Get-Current
if (-not $cur) { $cur = '(app value)' }
foreach ($m in $models) {
  $idx = $list.Items.Add($m)
  if ($m -eq $cur) { $list.SelectedIndex = $idx }
}
$status.Text = 'current override: ' + $cur

$btnApply.Add_Click({
  if ($list.SelectedItem -eq $null) { return }
  $obj = @{ model = [string]$list.SelectedItem } | ConvertTo-Json
  [IO.File]::WriteAllText($state, $obj, (New-Object Text.UTF8Encoding($false)))
  $status.Text = 'override -> ' + $list.SelectedItem + '  (applies to the next message)'
})

$btnClear.Add_Click({
  if (Test-Path $state) { Remove-Item $state -Force }
  $status.Text = 'override cleared: app uses its own model again'
})

[void]$form.ShowDialog()