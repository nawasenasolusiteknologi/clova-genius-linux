$ErrorActionPreference='Stop'
Add-Type -AssemblyName System.Runtime.WindowsRuntime
$null=[Windows.Storage.StorageFile,Windows.Storage,ContentType=WindowsRuntime]
$null=[Windows.Media.MediaProperties.MediaEncodingProfile,Windows.Media,ContentType=WindowsRuntime]
$null=[Windows.Media.Transcoding.MediaTranscoder,Windows.Media,ContentType=WindowsRuntime]
function AwaitResult($op,$type){
 $method=[System.WindowsRuntimeSystemExtensions].GetMethods() | Where-Object {$_.Name -eq 'AsTask' -and $_.GetParameters().Count -eq 1 -and $_.GetParameters()[0].ParameterType.Name -eq 'IAsyncOperation`1'} | Select-Object -First 1
 $task=$method.MakeGenericMethod($type).Invoke($null,@($op))
 $task.GetAwaiter().GetResult()
}
$dir=(Get-Location).Path
$src=AwaitResult ([Windows.Storage.StorageFile]::GetFileFromPathAsync("$dir\tone.mp3")) ([Windows.Storage.StorageFile])
$dst=AwaitResult ([Windows.Storage.StorageFile]::GetFileFromPathAsync("$dir\tone.wav")) ([Windows.Storage.StorageFile])
$prof=[Windows.Media.MediaProperties.MediaEncodingProfile]::CreateWav([Windows.Media.MediaProperties.AudioEncodingQuality]::High)
$prof.Audio=[Windows.Media.MediaProperties.AudioEncodingProperties]::CreatePcm(48000,2,16)
$tr=New-Object Windows.Media.Transcoding.MediaTranscoder
$r=AwaitResult ($tr.PrepareFileTranscodeAsync($src,$dst,$prof)) ([Windows.Media.Transcoding.PrepareTranscodeResult])
if (!$r.CanTranscode){throw 'Codec MP3 Windows tidak tersedia'}
$job=$r.TranscodeAsync()
$m=[System.WindowsRuntimeSystemExtensions].GetMethods() | Where-Object {$_.Name -eq 'AsTask' -and $_.GetParameters().Count -eq 1 -and $_.GetParameters()[0].ParameterType.Name -eq 'IAsyncActionWithProgress`1'} | Select-Object -First 1
$m.MakeGenericMethod([double]).Invoke($null,@($job)).GetAwaiter().GetResult() | Out-Null
