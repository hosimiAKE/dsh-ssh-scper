# dsh-ssh-scper: one native Win32 file chooser for the private-key field.
#
# Inputs (environment, never command-line source):
#   DSH_SCPER_PICK_TITLE  dialog title
#   DSH_SCPER_PICK_FILTER Win32 filter string, "label|pattern|label|pattern"
#   DSH_SCPER_PICK_DIR    optional initial directory
#   DSH_SCPER_PICK_DRYRUN when "1", print a sentinel and exit without a dialog
#
# stdout carries only the selected absolute path. Cancellation writes nothing
# and exits 0; failures go to stderr with a non-zero exit code, so the Host can
# tell "the operator dismissed it" from "the chooser could not open".

$ErrorActionPreference = 'Stop'
# The Host decodes stdout/stderr as UTF-8; without this, a Chinese user name or
# folder in the chosen path would arrive as the console code page instead.
[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding $false
$OutputEncoding = New-Object System.Text.UTF8Encoding $false

if ($env:DSH_SCPER_PICK_DRYRUN -eq '1') {
  if ([string]::IsNullOrEmpty($env:DSH_SCPER_PICK_PROBE)) {
    [Console]::Out.Write('DSH_SCPER_PICK_DRYRUN_OK')
  } else {
    [Console]::Out.Write($env:DSH_SCPER_PICK_PROBE)
  }
  [Console]::Out.Flush()
  exit 0
}

try {
  Add-Type -AssemblyName System.Windows.Forms
  Add-Type -AssemblyName System.Drawing
  [System.Windows.Forms.Application]::EnableVisualStyles()

  $dialog = New-Object System.Windows.Forms.OpenFileDialog
  if ([string]::IsNullOrWhiteSpace($env:DSH_SCPER_PICK_TITLE)) {
    $dialog.Title = 'Select private key file'
  } else {
    $dialog.Title = $env:DSH_SCPER_PICK_TITLE
  }
  if ([string]::IsNullOrWhiteSpace($env:DSH_SCPER_PICK_FILTER)) {
    $dialog.Filter = 'All files (*.*)|*.*'
  } else {
    $dialog.Filter = $env:DSH_SCPER_PICK_FILTER
  }
  $dialog.CheckFileExists = $true
  $dialog.CheckPathExists = $true
  $dialog.Multiselect = $false
  $dialog.RestoreDirectory = $true
  $dialog.AddExtension = $false

  $start = ''
  if (-not [string]::IsNullOrWhiteSpace($env:DSH_SCPER_PICK_DIR) -and (Test-Path -LiteralPath $env:DSH_SCPER_PICK_DIR -PathType Container)) {
    $start = (Resolve-Path -LiteralPath $env:DSH_SCPER_PICK_DIR).ProviderPath
  } elseif (-not [string]::IsNullOrWhiteSpace($env:USERPROFILE)) {
    $sshDir = Join-Path $env:USERPROFILE '.ssh'
    if (Test-Path -LiteralPath $sshDir -PathType Container) { $start = $sshDir }
  }
  if ($start -ne '') { $dialog.InitialDirectory = $start }

  # A zero-size off-screen topmost owner gives the background Host (which has no
  # foreground window) a live activation owner, so the chooser opens in front
  # instead of behind the application window.
  $owner = New-Object System.Windows.Forms.Form
  $owner.ShowInTaskbar = $false
  $owner.FormBorderStyle = [System.Windows.Forms.FormBorderStyle]::None
  $owner.StartPosition = [System.Windows.Forms.FormStartPosition]::Manual
  $owner.Location = New-Object System.Drawing.Point(-32000, -32000)
  $owner.Size = New-Object System.Drawing.Size(1, 1)
  $owner.TopMost = $true
  try {
    $owner.Show()
    $owner.Activate()
    $result = $dialog.ShowDialog($owner)
    if ($result -eq [System.Windows.Forms.DialogResult]::OK) {
      [Console]::Out.Write($dialog.FileName)
      [Console]::Out.Flush()
    }
  } finally {
    $dialog.Dispose()
    $owner.Close()
    $owner.Dispose()
  }
  exit 0
} catch {
  [Console]::Error.WriteLine($_.Exception.Message)
  exit 1
}
