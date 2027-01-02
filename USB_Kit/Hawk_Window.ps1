<#
    The start window for a collection on Windows. Used by Start-Hawk.ps1, which first checks the kit.
    It only asks, shows and starts: the collection itself is Start-Hawk.ps1 -Unattended in a second process.
    Uses what belongs to Windows (WPF). Nothing is installed, compiled or loaded from the internet.
#>

# No window without a desktop: remote sessions, services and Windows Server Core get the text menu.
function Test-HawkWindow {
    if ([Diagnostics.Process]::GetCurrentProcess().SessionId -eq 0 -or $Host.Name -ne 'ConsoleHost' -or [Threading.Thread]::CurrentThread.GetApartmentState() -ne 'STA') { return $false }
    if ($ExecutionContext.SessionState.LanguageMode -ne 'FullLanguage') { return $false }
    try { Add-Type -AssemblyName PresentationFramework, PresentationCore, WindowsBase -ErrorAction Stop; $true } catch { $false }
}

function Show-HawkMessage([string]$Text, [string]$Buttons = 'OK') {
    [Windows.MessageBox]::Show($Text, 'Hawk collection', $Buttons, $(if ($Buttons -eq 'OK') { 'Warning' } else { 'Question' }))
}

# Drives that can take the evidence. Never the Windows drive and never the network.
function Get-EvidencePlace([string]$OwnPlace, [string]$Wanted) {
    $Sys = [IO.Path]::GetPathRoot($env:SystemRoot).TrimEnd('\')
    $Bus = @{}
    try {
        $Disk = @{}; foreach ($d in Get-CimInstance -Namespace root\Microsoft\Windows\Storage -ClassName MSFT_Disk -OperationTimeoutSec 10 -ErrorAction Stop) { $Disk[[int]$d.Number] = [int]$d.BusType }
        foreach ($p in Get-CimInstance -Namespace root\Microsoft\Windows\Storage -ClassName MSFT_Partition -OperationTimeoutSec 10 -ErrorAction Stop) { if ([int]$p.DriveLetter) { $Bus["$([char]$p.DriveLetter)"] = $Disk[[int]$p.DiskNumber] } }
    } catch { }
    $Rows = foreach ($d in [IO.DriveInfo]::GetDrives()) {
        $L = $d.Name.TrimEnd('\')
        if (-not $d.IsReady -or $d.DriveType -in 'Network', 'CDRom' -or $L -eq $Sys) { continue }
        $Own = [IO.Path]::GetPathRoot($OwnPlace).TrimEnd('\') -eq $L
        $Marked = Test-Path -LiteralPath "$L\HAWK-EVIDENCE.txt"
        # 7 = USB, 12 = SD card. Unknown counts as part of the computer, to be careful.
        $Outside = $d.DriveType -eq 'Removable' -or $Bus[$L.Substring(0, 1)] -in 7, 12
        New-EvidencePlace $(if ($Own -and -not $Marked) { $OwnPlace } else { "$L\Evidence" }) $d $Outside $(if ($Marked) { 0 } elseif ($Outside -and $Own) { 1 } elseif ($Own) { 2 } elseif ($Outside) { 3 } else { 4 })
    }
    if ($Wanted) {
        try { $Wanted = [IO.Path]::GetFullPath($Wanted).TrimEnd('\') } catch { $Wanted = '' }
        $L = "$Wanted\".Substring(0, [math]::Min(1, $Wanted.Length))
        $Same = @($Rows | Where-Object { $_.Path -eq $Wanted })
        if ($Same.Count) { $Same[0].Rank = -1 }
        elseif ($Wanted -match '^[A-Za-z]:' -and "$($L):" -ne $Sys) { $Rows = @(New-EvidencePlace $Wanted (New-Object IO.DriveInfo $L) ($Bus[$L] -in 7, 12) (-1)) + @($Rows) }
    }
    @($Rows | Where-Object { $_ } | Sort-Object Rank, Path)
}
function New-EvidencePlace([string]$Path, $Drive, [bool]$Outside, [int]$Rank) {
    $Free = 0; $Format = ''; try { $Free = [math]::Round($Drive.AvailableFreeSpace / 1GB, 1); $Format = $Drive.DriveFormat } catch { }
    [PSCustomObject]@{ Path = $Path; FreeGB = $Free; Format = $Format; Outside = $Outside; Rank = $Rank
        Text = "$Path     $(if ($Rank -eq 0) { 'evidence drive, ' } elseif ($Outside) { 'USB drive, ' } else { 'disk of this computer, ' })$Format, $Free GB free" }
}

# What stops a start, in the words of the window. Empty = ready.
function Get-StartProblem($Mode, $Case, $Name, $Place, [bool]$Secrets, [string]$P1, [string]$P2, [bool]$IsAdmin, [double]$RamGB) {
    $Memory = $Mode -in 'memory', 'everything'
    if ("$Case$Name" -match '"') { return 'Quotation marks are not allowed.' }
    if ($Mode -ne 'again' -and -not "$Case".Trim()) { return 'Enter the case number.' }
    if (-not "$Name".Trim()) { return 'Enter your name. It goes into the chain of custody.' }
    if (-not $Place) { return 'Choose where to save. Connect an evidence drive if the list is empty.' }
    if ($Memory -and -not $IsAdmin) { return 'Copying the memory needs administrator rights.' }
    if ($Memory -and $Place.Format -like 'FAT*' -and $RamGB -ge 3.9) { return 'This drive is FAT32 and cannot hold files over 4 GB. Use an exFAT or NTFS drive for the memory.' }
    $Need = if ($Memory) { [math]::Ceiling($RamGB * 1.1) + 5 } else { 2 }
    if ($Place.FreeGB -lt $Need) { return "This needs about $Need GB, only $($Place.FreeGB) GB is free." }
    if ($Secrets -and $P1.Length -lt 12) { return 'The password for the encrypted file needs 12 characters or more.' }
    if ($Secrets -and $P1 -cne $P2) { return 'The two passwords differ.' }
    ''
}

# Quotes one argument for a Windows command line.
function ConvertTo-Argument([string]$Text) { '"' + ($Text -replace '(\\+)$', '$1$1') + '"' }

$HawkXaml = @'
<Window xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation" xmlns:x="http://schemas.microsoft.com/winfx/2006/xaml"
        Title="Hawk collection" Width="1060" Height="780" MinWidth="820" MinHeight="560" WindowStartupLocation="CenterScreen"
        FontFamily="Segoe UI" FontSize="14" Foreground="#14213A" Background="#F3F5F9" UseLayoutRounding="True" TextOptions.TextFormattingMode="Display">
<Window.Resources>
  <SolidColorBrush x:Key="Go" Color="#0B5CAD"/><SolidColorBrush x:Key="Mut" Color="#526078"/><SolidColorBrush x:Key="Line" Color="#DDE3EC"/><SolidColorBrush x:Key="Firm" Color="#8592A8"/>
  <Style x:Key="Focus"><Setter Property="Control.Template"><Setter.Value><ControlTemplate><Rectangle Margin="-3" RadiusX="6" RadiusY="6" Stroke="#0B5CAD" StrokeThickness="2"/></ControlTemplate></Setter.Value></Setter></Style>
  <Style TargetType="Button">
    <Setter Property="Padding" Value="16,8"/><Setter Property="Background" Value="White"/><Setter Property="Foreground" Value="#14213A"/><Setter Property="BorderBrush" Value="#C3CCDA"/><Setter Property="FontWeight" Value="SemiBold"/><Setter Property="FocusVisualStyle" Value="{StaticResource Focus}"/>
    <Setter Property="Template"><Setter.Value><ControlTemplate TargetType="Button">
      <Border x:Name="b" Background="{TemplateBinding Background}" BorderBrush="{TemplateBinding BorderBrush}" BorderThickness="1" CornerRadius="4" Padding="{TemplateBinding Padding}"><ContentPresenter HorizontalAlignment="Center" VerticalAlignment="Center"/></Border>
      <ControlTemplate.Triggers><Trigger Property="IsMouseOver" Value="True"><Setter TargetName="b" Property="Opacity" Value="0.88"/></Trigger><Trigger Property="IsEnabled" Value="False"><Setter TargetName="b" Property="Opacity" Value="0.45"/></Trigger></ControlTemplate.Triggers>
    </ControlTemplate></Setter.Value></Setter>
  </Style>
  <Style x:Key="Main" TargetType="Button" BasedOn="{StaticResource {x:Type Button}}"><Setter Property="Background" Value="{StaticResource Go}"/><Setter Property="BorderBrush" Value="{StaticResource Go}"/><Setter Property="Foreground" Value="White"/></Style>
  <Style x:Key="Box" TargetType="Control"><Setter Property="Padding" Value="8,7"/><Setter Property="BorderBrush" Value="{StaticResource Firm}"/><Setter Property="Background" Value="White"/><Setter Property="Template"><Setter.Value><ControlTemplate TargetType="Control">
      <Border x:Name="b" Background="{TemplateBinding Background}" BorderBrush="{TemplateBinding BorderBrush}" BorderThickness="1" CornerRadius="4"><ScrollViewer x:Name="PART_ContentHost"/></Border>
      <ControlTemplate.Triggers><Trigger Property="IsKeyboardFocused" Value="True"><Setter TargetName="b" Property="BorderBrush" Value="#0B5CAD"/><Setter TargetName="b" Property="BorderThickness" Value="2"/><Setter TargetName="b" Property="Margin" Value="-1"/></Trigger><Trigger Property="IsEnabled" Value="False"><Setter TargetName="b" Property="Background" Value="#EDF0F5"/></Trigger></ControlTemplate.Triggers>
    </ControlTemplate></Setter.Value></Setter></Style>
  <Style TargetType="TextBox" BasedOn="{StaticResource Box}"/><Style TargetType="PasswordBox" BasedOn="{StaticResource Box}"/>
  <Style x:Key="Card" TargetType="Border"><Setter Property="Background" Value="White"/><Setter Property="BorderBrush" Value="{StaticResource Line}"/><Setter Property="BorderThickness" Value="1"/><Setter Property="CornerRadius" Value="6"/><Setter Property="Padding" Value="18,14,18,16"/><Setter Property="Margin" Value="0,0,0,14"/></Style>
  <Style x:Key="H1" TargetType="TextBlock"><Setter Property="FontSize" Value="23"/><Setter Property="FontWeight" Value="SemiBold"/><Setter Property="TextWrapping" Value="Wrap"/></Style>
  <Style x:Key="H2" TargetType="TextBlock"><Setter Property="FontSize" Value="15.5"/><Setter Property="FontWeight" Value="SemiBold"/><Setter Property="Margin" Value="0,0,0,10"/></Style>
  <Style x:Key="Quiet" TargetType="TextBlock"><Setter Property="Foreground" Value="{StaticResource Mut}"/><Setter Property="TextWrapping" Value="Wrap"/></Style>
  <Style x:Key="Lab" TargetType="TextBlock"><Setter Property="FontWeight" Value="SemiBold"/><Setter Property="FontSize" Value="13"/><Setter Property="Margin" Value="0,0,0,5"/></Style>
  <Style x:Key="Rail" TargetType="TextBlock"><Setter Property="Foreground" Value="#A9B8D2"/><Setter Property="TextWrapping" Value="Wrap"/><Setter Property="FontSize" Value="12.5"/></Style>
  <Style TargetType="RadioButton">
    <Setter Property="Margin" Value="0,0,0,6"/><Setter Property="FocusVisualStyle" Value="{StaticResource Focus}"/><Setter Property="Cursor" Value="Hand"/>
    <Setter Property="Template"><Setter.Value><ControlTemplate TargetType="RadioButton">
      <Border x:Name="b" Background="White" BorderBrush="{StaticResource Line}" BorderThickness="1" CornerRadius="5" Padding="12,9"><DockPanel>
        <Grid DockPanel.Dock="Left" Width="18" Height="18" Margin="0,1,12,0" VerticalAlignment="Top"><Ellipse x:Name="o" Stroke="{StaticResource Firm}" StrokeThickness="1.5" Fill="White"/><Ellipse x:Name="i" Width="9" Height="9" Fill="#0B5CAD" Visibility="Hidden"/></Grid>
        <StackPanel><TextBlock Text="{TemplateBinding Content}" FontWeight="SemiBold"/><TextBlock Text="{TemplateBinding Tag}" Style="{StaticResource Quiet}" FontSize="13"/></StackPanel>
      </DockPanel></Border>
      <ControlTemplate.Triggers><Trigger Property="IsMouseOver" Value="True"><Setter TargetName="b" Property="Background" Value="#F7F9FC"/></Trigger>
        <Trigger Property="IsChecked" Value="True"><Setter TargetName="b" Property="Background" Value="#E5EFFA"/><Setter TargetName="b" Property="BorderBrush" Value="#0B5CAD"/><Setter TargetName="o" Property="Stroke" Value="#0B5CAD"/><Setter TargetName="i" Property="Visibility" Value="Visible"/></Trigger></ControlTemplate.Triggers>
    </ControlTemplate></Setter.Value></Setter>
  </Style>
  <Style x:Key="Clean" TargetType="ListViewItem"><Setter Property="HorizontalContentAlignment" Value="Stretch"/><Setter Property="Focusable" Value="False"/><Setter Property="Template"><Setter.Value><ControlTemplate TargetType="ListViewItem"><Border BorderBrush="#E8ECF3" BorderThickness="0,0,0,1" Padding="0,8"><ContentPresenter/></Border></ControlTemplate></Setter.Value></Setter></Style>
</Window.Resources>
<Grid><Grid.ColumnDefinitions><ColumnDefinition Width="216"/><ColumnDefinition/></Grid.ColumnDefinitions>
  <Border Background="#0A1731"><DockPanel Margin="18,18,16,18">
    <StackPanel DockPanel.Dock="Top" Orientation="Horizontal" Margin="0,0,0,24"><Viewbox Width="26" Height="26"><Canvas Width="26" Height="26"><Path Fill="#6BBCFF" Data="M2 5c6 .4 9.6 2.6 11 6.5C14.4 7.6 18 5.400 24 5c-1 6-4 9.500-8 11l-3 6-3-6C6 14.500 3 11 2 5z"/></Canvas></Viewbox><TextBlock Text="Hawk" Foreground="White" FontSize="18" FontWeight="SemiBold" Margin="10,0,0,0"/></StackPanel>
    <StackPanel DockPanel.Dock="Bottom">
      <TextBlock Style="{StaticResource Rail}" Text="This computer"/><TextBlock x:Name="Computer" Style="{StaticResource Rail}" Foreground="White" FontWeight="SemiBold" Margin="0,0,0,10"/>
      <TextBlock Style="{StaticResource Rail}" Text="Administrator rights"/><TextBlock x:Name="Admin" Style="{StaticResource Rail}" Foreground="White" FontWeight="SemiBold" Margin="0,0,0,10"/>
      <StackPanel x:Name="IdPart"><TextBlock Style="{StaticResource Rail}" Text="Kit ID, compare it with your label"/><TextBlock x:Name="KitId" Style="{StaticResource Rail}" Foreground="White" FontWeight="SemiBold" Margin="0,0,0,10"/></StackPanel>
      <TextBlock Style="{StaticResource Rail}" Text="Works without the internet. Nothing is installed here."/>
      <TextBlock Style="{StaticResource Rail}" FontSize="11.5" Margin="0,8,0,0" Text="Developed by Subash J"/>
    </StackPanel>
    <StackPanel>
      <Border x:Name="S1" CornerRadius="4" Padding="12,9" Margin="0,0,0,4"><TextBlock Text="1   Set up" Foreground="White"/></Border>
      <Border x:Name="S2" CornerRadius="4" Padding="12,9" Margin="0,0,0,4"><TextBlock Text="2   Collect" Foreground="White"/></Border>
      <Border x:Name="S3" CornerRadius="4" Padding="12,9"><TextBlock Text="3   Result" Foreground="White"/></Border>
    </StackPanel></DockPanel></Border>

  <DockPanel x:Name="Setup" Grid.Column="1">
    <Border DockPanel.Dock="Bottom" Background="White" BorderBrush="{StaticResource Line}" BorderThickness="0,1,0,0" Padding="26,14"><DockPanel>
      <Button x:Name="Start" DockPanel.Dock="Right" Style="{StaticResource Main}" Content="Start collection" Padding="24,10" IsDefault="True"/>
      <TextBlock x:Name="Problem" Style="{StaticResource Quiet}" VerticalAlignment="Center" Margin="0,0,20,0" AutomationProperties.LiveSetting="Polite"/></DockPanel></Border>
    <ScrollViewer VerticalScrollBarVisibility="Auto" Focusable="False"><StackPanel Margin="26,22,26,8">
      <TextBlock Style="{StaticResource H1}" Text="Collect evidence from this computer"/>
      <TextBlock Style="{StaticResource Quiet}" Margin="0,3,0,16" Text="Get written permission first. Disconnect the computer from the network, and do not restart it or switch it off."/>
      <Border x:Name="NoAdmin" Background="#FFF6DD" BorderBrush="#E5C566" BorderThickness="1" CornerRadius="6" Padding="16,11" Margin="0,0,0,14" Visibility="Collapsed"><TextBlock TextWrapping="Wrap" Text="Without administrator rights Windows hides much of the evidence. Close this window and start again as administrator if you can."/></Border>
      <Border Style="{StaticResource Card}"><Grid><Grid.ColumnDefinitions><ColumnDefinition/><ColumnDefinition Width="18"/><ColumnDefinition/></Grid.ColumnDefinitions>
        <StackPanel><TextBlock Style="{StaticResource Lab}" Text="Case number"/><TextBox x:Name="CaseBox" MaxLength="80" AutomationProperties.Name="Case number"/></StackPanel>
        <StackPanel Grid.Column="2"><TextBlock Style="{StaticResource Lab}" Text="Your name"/><TextBox x:Name="NameBox" MaxLength="80" AutomationProperties.Name="Your name"/></StackPanel></Grid></Border>
      <Border Style="{StaticResource Card}"><StackPanel><TextBlock Style="{StaticResource H2}" Text="What to collect"/>
        <RadioButton x:Name="quick" GroupName="m" Content="Quick first look" Tag="Running state, logs, autostart, accounts and the most important files."/>
        <RadioButton x:Name="full" GroupName="m" Content="Full" IsChecked="True" Tag="All items, without a copy of the memory."/>
        <RadioButton x:Name="memory" GroupName="m" Content="Full with memory" Tag="Best when malware may be running. The memory is lost when the computer restarts."/>
        <RadioButton x:Name="everything" GroupName="m" Content="Everything" Tag="Full with memory, plus large places such as mail stores and downloads. Very slow."/>
        <RadioButton x:Name="again" GroupName="m" Content="Missing items again" Tag="Only what is missing in the last collection of this computer. The first evidence is not touched." Margin="0"/>
      </StackPanel></Border>
      <Border Style="{StaticResource Card}"><StackPanel><TextBlock Style="{StaticResource H2}" Text="Where to save"/>
        <DockPanel><Button x:Name="Other" DockPanel.Dock="Right" Content="Other folder" Margin="10,0,0,0"/><ComboBox x:Name="Place" DisplayMemberPath="Text" Padding="9,8" VerticalContentAlignment="Center" AutomationProperties.Name="Where to save"/></DockPanel>
        <TextBlock x:Name="PlaceNote" Style="{StaticResource Quiet}" Margin="0,8,0,0" FontSize="13"/></StackPanel></Border>
      <Border Style="{StaticResource Card}"><StackPanel>
        <CheckBox x:Name="Viewer" IsChecked="True" VerticalContentAlignment="Center"><TextBlock TextWrapping="Wrap" FontWeight="SemiBold" Text="Make the page to look at everything"/></CheckBox>
        <TextBlock Style="{StaticResource Quiet}" Margin="22,3,0,0" FontSize="13" Text="OPEN-RESULT.html, made last, from the sealed evidence. Usually one to five minutes. Turn it off to leave this computer sooner: your own computer can make it too."/></StackPanel></Border>
      <Border Style="{StaticResource Card}" x:Name="SecretPart"><StackPanel>
        <CheckBox x:Name="Secrets" VerticalContentAlignment="Center"><TextBlock TextWrapping="Wrap" FontWeight="SemiBold" Text="Also copy files that hold passwords and keys"/></CheckBox>
        <TextBlock Style="{StaticResource Quiet}" Margin="22,3,0,0" FontSize="13" Text="Only with written permission. They go into one encrypted file. Without its password nobody can open it. If this is off, they are only listed."/>
        <Grid x:Name="Passwords" Margin="22,12,0,0" Visibility="Collapsed"><Grid.ColumnDefinitions><ColumnDefinition/><ColumnDefinition Width="18"/><ColumnDefinition/></Grid.ColumnDefinitions>
          <StackPanel><TextBlock Style="{StaticResource Lab}" Text="Password, 12 characters or more"/><PasswordBox x:Name="P1" AutomationProperties.Name="Password for the encrypted file"/></StackPanel>
          <StackPanel Grid.Column="2"><TextBlock Style="{StaticResource Lab}" Text="The same password again"/><PasswordBox x:Name="P2" AutomationProperties.Name="The same password again"/></StackPanel></Grid></StackPanel></Border>
    </StackPanel></ScrollViewer></DockPanel>

  <DockPanel x:Name="Running" Grid.Column="1" Visibility="Collapsed" Margin="26,22,26,20">
    <StackPanel DockPanel.Dock="Top"><TextBlock x:Name="RunTitle" Style="{StaticResource H1}" Text="Collecting"/><TextBlock Style="{StaticResource Quiet}" Margin="0,3,0,16" Text="Do not restart this computer or switch it off, and leave the drives connected. Use the computer as little as possible."/>
      <Border Style="{StaticResource Card}"><StackPanel>
        <DockPanel><TextBlock x:Name="Clock" DockPanel.Dock="Right" Style="{StaticResource Quiet}"/><TextBlock x:Name="Now" FontWeight="SemiBold" FontSize="15.5" TextTrimming="CharacterEllipsis" AutomationProperties.LiveSetting="Polite"/></DockPanel>
        <TextBlock x:Name="NowWhat" Style="{StaticResource Quiet}" Margin="0,2,0,12" MinHeight="19"/>
        <ProgressBar x:Name="Bar" Height="8" Foreground="#0B5CAD" Background="#DFE5EE" BorderThickness="0" Minimum="0" AutomationProperties.Name="Progress"/>
        <DockPanel Margin="0,12,0,0"><Button x:Name="Stop" DockPanel.Dock="Right" Content="Stop after this step"/><TextBlock x:Name="Count" Style="{StaticResource Quiet}" VerticalAlignment="Center"/></DockPanel>
      </StackPanel></Border></StackPanel>
    <Border Style="{StaticResource Card}" Margin="0" Padding="18,14,6,6"><DockPanel><TextBlock DockPanel.Dock="Top" Style="{StaticResource H2}" Text="Finished steps, newest first"/>
      <ListView x:Name="Steps" BorderThickness="0" Background="Transparent" Focusable="False" ItemContainerStyle="{StaticResource Clean}" ScrollViewer.HorizontalScrollBarVisibility="Disabled" AutomationProperties.Name="Finished steps"><ListView.ItemTemplate><DataTemplate>
        <Grid Margin="0,0,12,0"><Grid.ColumnDefinitions><ColumnDefinition Width="104"/><ColumnDefinition/><ColumnDefinition Width="70"/></Grid.ColumnDefinitions>
          <StackPanel Orientation="Horizontal" VerticalAlignment="Top"><Ellipse Width="9" Height="9" Fill="{Binding Colour}" Margin="0,2,8,0"/><TextBlock Text="{Binding State}" FontSize="13"/></StackPanel>
          <StackPanel Grid.Column="1"><TextBlock Text="{Binding Name}" FontWeight="SemiBold" TextWrapping="Wrap"/><TextBlock Text="{Binding Note}" Style="{StaticResource Quiet}" FontSize="13" Visibility="{Binding NoteShown}"/></StackPanel>
          <TextBlock Grid.Column="2" Text="{Binding Time}" Style="{StaticResource Quiet}" TextAlignment="Right" FontSize="13"/></Grid></DataTemplate></ListView.ItemTemplate></ListView></DockPanel></Border></DockPanel>

  <DockPanel x:Name="Done" Grid.Column="1" Visibility="Collapsed">
    <Border DockPanel.Dock="Bottom" Background="White" BorderBrush="{StaticResource Line}" BorderThickness="0,1,0,0" Padding="26,14"><DockPanel LastChildFill="False">
      <Button x:Name="Close" DockPanel.Dock="Right" Style="{StaticResource Main}" Content="Close"/><Button x:Name="More" DockPanel.Dock="Right" Content="Collect missing items" Margin="0,0,10,0"/><Button x:Name="Report" DockPanel.Dock="Right" Content="Open full report" Margin="0,0,10,0"/></DockPanel></Border>
    <ScrollViewer VerticalScrollBarVisibility="Auto" Focusable="False"><StackPanel Margin="26,22,26,8">
      <TextBlock x:Name="Head" Style="{StaticResource H1}" AutomationProperties.LiveSetting="Assertive"/><TextBlock x:Name="Sub" Style="{StaticResource Quiet}" Margin="0,3,0,16"/>
      <Border x:Name="Tiles" Style="{StaticResource Card}" Padding="0"><UniformGrid x:Name="TileRow" Rows="1"/></Border>
      <Border x:Name="Where" Style="{StaticResource Card}"><StackPanel><TextBlock Style="{StaticResource H2}" Text="Evidence"/><TextBox x:Name="Folder" IsReadOnly="True" TextWrapping="Wrap" FontFamily="Consolas" FontSize="13" AutomationProperties.Name="Evidence folder"/>
        <TextBlock x:Name="KitNote" Style="{StaticResource Quiet}" Margin="0,10,0,0" FontSize="13"/></StackPanel></Border>
      <Border x:Name="Gaps" Style="{StaticResource Card}"><StackPanel><TextBlock Style="{StaticResource H2}" Text="Not complete"/>
        <ItemsControl x:Name="GapRows"><ItemsControl.ItemTemplate><DataTemplate><Border BorderBrush="#E8ECF3" BorderThickness="0,1,0,0" Padding="0,9"><Grid><Grid.ColumnDefinitions><ColumnDefinition Width="104"/><ColumnDefinition/></Grid.ColumnDefinitions>
          <StackPanel Orientation="Horizontal" VerticalAlignment="Top"><Ellipse Width="9" Height="9" Fill="{Binding Colour}" Margin="0,2,8,0"/><TextBlock Text="{Binding State}" FontSize="13"/></StackPanel>
          <StackPanel Grid.Column="1"><TextBlock Text="{Binding Name}" FontWeight="SemiBold" TextWrapping="Wrap"/><TextBlock Text="{Binding Note}" TextWrapping="Wrap" FontSize="13"/><TextBlock Text="{Binding Fix}" Style="{StaticResource Quiet}" FontSize="13" Visibility="{Binding FixShown}"/></StackPanel></Grid></Border></DataTemplate></ItemsControl.ItemTemplate></ItemsControl></StackPanel></Border>
      <Border x:Name="Next" Style="{StaticResource Card}"><StackPanel><TextBlock Style="{StaticResource H2}" Text="Next"/><TextBlock x:Name="NextText" TextWrapping="Wrap" LineHeight="21"/></StackPanel></Border>
    </StackPanel></ScrollViewer></DockPanel>
</Grid></Window>
'@

function Show-HawkWindow {
    param([string]$Engine, [string]$OwnPlace, [string]$Toolkit, [string]$KitId, [bool]$IsAdmin, [string]$Evidence, [string]$Investigator)
    Set-StrictMode -Off
    # Drawn by the processor: loading the graphics driver would leave its cache files on the examined disk.
    [Windows.Media.RenderOptions]::ProcessRenderMode = 'SoftwareOnly'
    Import-Module "$Toolkit\Scripts\Infrastructure\Collection_Report.psm1" -Force
    $W = [Windows.Markup.XamlReader]::Parse($HawkXaml)
    $U = @{}; foreach ($m in [regex]::Matches($HawkXaml, 'x:Name="(\w+)"')) { $n = $m.Groups[1].Value; $e = $W.FindName($n); if ($e) { $U[$n] = $e } }
    # The wing as the icon of the window
    $v = New-Object Windows.Media.DrawingVisual; $dc = $v.RenderOpen(); $dc.PushTransform((New-Object Windows.Media.ScaleTransform 2.4, 2.4))
    $dc.DrawGeometry('#0B5CAD', $null, [Windows.Media.Geometry]::Parse('M2 5c6 .4 9.6 2.6 11 6.5C14.4 7.6 18 5.4 24 5c-1 6-4 9.5-8 11l-3 6-3-6C6 14.5 3 11 2 5z')); $dc.Close()
    $b = New-Object Windows.Media.Imaging.RenderTargetBitmap 64, 64, 96, 96, ([Windows.Media.PixelFormats]::Pbgra32); $b.Render($v); $W.Icon = $b
    $S = @{ Step = 'Setup'; Process = $null; Out = $null; Err = $null; Folder = ''; Lines = New-Object 'System.Collections.Generic.List[string]'; Seen = @{}; Started = $null; Total = 0; Asked = $false; Result = $null; Code = -1; Busy = $false; Ready = $false }
    $RamGB = [math]::Round((Get-CimInstance Win32_ComputerSystem).TotalPhysicalMemory / 1GB, 1)
    $Colour = @{ Collected = '#2F7D32'; Partly = '#B7791F'; Failed = '#B3261E'; NotStarted = '#B3261E'; NotHere = '#8592A8'; Skipped = '#8592A8' }
    $Word = @{ Collected = 'Collected'; Partly = 'Partly'; Failed = 'Failed'; NotStarted = 'Not started'; NotHere = 'Not here'; Skipped = 'Not asked for' }

    $U.Computer.Text = $env:COMPUTERNAME
    $U.Admin.Text = if ($IsAdmin) { 'Yes' } else { 'No' }
    if (-not $IsAdmin) { $U.NoAdmin.Visibility = 'Visible'; $U.SecretPart.Visibility = 'Collapsed' }
    if ($KitId) { $U.KitId.Text = $KitId } else { $U.IdPart.Visibility = 'Collapsed' }
    $U.NameBox.Text = $Investigator

    $Mode = { foreach ($n in 'quick', 'full', 'memory', 'everything', 'again') { if ($U[$n].IsChecked) { return $n } } }
    $Show = { param($Name)
        $S.Step = $Name
        foreach ($n in 'Setup', 'Running', 'Done') { $U[$n].Visibility = if ($n -eq $Name) { 'Visible' } else { 'Collapsed' } }
        $i = 0; foreach ($n in 'Setup', 'Running', 'Done') { $i++; $U["S$i"].Background = if ($n -eq $Name) { '#1B3057' } else { 'Transparent' }; $U["S$i"].Child.FontWeight = if ($n -eq $Name) { 'SemiBold' } else { 'Normal' }; $U["S$i"].Child.Opacity = if ($n -eq $Name) { 1 } else { 0.7 } }
    }
    $Places = { param([string]$Want)
        $S.Busy = $true
        $Old = if ($Want) { $Want } elseif ($U.Place.SelectedItem) { $U.Place.SelectedItem.Path } else { '' }
        $All = @(Get-EvidencePlace $OwnPlace $Old)
        $U.Place.Items.Clear(); foreach ($p in $All) { [void]$U.Place.Items.Add($p) }
        # A disk inside the computer is chosen by itself only when the toolkit already runs from it.
        if ($All.Count -and $All[0].Rank -le 2) { $U.Place.SelectedIndex = 0 }
        $S.Busy = $false
    }
    $Check = {
        if ($S.Busy) { return }
        $m = & $Mode; $p = $U.Place.SelectedItem
        $U.CaseBox.IsEnabled = $m -ne 'again'
        $U.PlaceNote.Text = if (-not $p) { 'The Windows drive is not offered: writing there can destroy deleted files.' }
            elseif (-not $p.Outside) { 'This disk belongs to the computer, as far as Windows says. Writing there can destroy its deleted files. A USB evidence drive is better.' }
            elseif ($KitId -and $p.Path -eq $OwnPlace) { 'Tools and evidence share one drive. Two drives are safer: the tools can then stay write-protected.' }
            else { 'A new folder is made there for this collection.' }
        $t = Get-StartProblem $m $U.CaseBox.Text $U.NameBox.Text $p ([bool]$U.Secrets.IsChecked) $U.P1.Password $U.P2.Password $IsAdmin $RamGB
        $S.Ready = -not $t; $U.Start.IsEnabled = $S.Ready
        $U.Problem.Text = if ($t) { $t } elseif ($m -in 'memory', 'everything') { "Ready. The copy of the memory needs about $([math]::Ceiling($RamGB)) GB." } else { 'Ready.' }
    }

    $Begin = {
        $p = $U.Place.SelectedItem; $m = & $Mode
        $a = '-NoProfile -NonInteractive -ExecutionPolicy Bypass -File ' + (ConvertTo-Argument $Engine) + " -Unattended -Mode $m -Investigator " + (ConvertTo-Argument $U.NameBox.Text.Trim()) + ' -Evidence ' + (ConvertTo-Argument $p.Path)
        if ($m -ne 'again') { $a += ' -Case ' + (ConvertTo-Argument $U.CaseBox.Text.Trim()) }
        if (-not $IsAdmin) { $a += ' -NoAdmin' }
        if (-not $U.Viewer.IsChecked) { $a += ' -NoViewer' }
        $i = New-Object Diagnostics.ProcessStartInfo "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe", $a
        $i.UseShellExecute = $false; $i.CreateNoWindow = $true; $i.RedirectStandardOutput = $true; $i.RedirectStandardError = $true; $i.RedirectStandardInput = $true
        $i.EnvironmentVariables['DFIR_STARTED_FROM'] = "start window (process $PID)"
        if ($U.Secrets.IsChecked) { $i.EnvironmentVariables['DFIR_SECRETS_PASSWORD'] = $U.P1.Password } else { [void]$i.EnvironmentVariables.Remove('DFIR_SECRETS_PASSWORD') }
        $S.Lines.Clear(); $S.Seen = @{}; $S.Folder = ''; $S.Total = 0; $S.Asked = $false; $S.Result = $null; $S.Started = [Diagnostics.Stopwatch]::StartNew()
        $U.Steps.Items.Clear(); $U.Bar.IsIndeterminate = $true; $U.Now.Text = 'Getting ready'; $U.NowWhat.Text = ''; $U.Count.Text = ''; $U.RunTitle.Text = 'Collecting'
        $U.Stop.IsEnabled = $false; $U.Stop.Visibility = 'Visible'; $U.Stop.Content = 'Stop after this step'
        $S.Process = [Diagnostics.Process]::Start($i); $S.Process.StandardInput.Close()
        $S.Out = $S.Process.StandardOutput.ReadLineAsync(); $S.Err = $S.Process.StandardError.ReadLineAsync()
        $U.P1.Clear(); $U.P2.Clear(); $U.Secrets.IsChecked = $false
        & $Show 'Running'; $Timer.Start()
    }

    # Text of the second process, read without waiting for it.
    $Drain = { param($Name, $Reader)
        $n = 0
        while ($S[$Name] -and $S[$Name].IsCompleted -and $n -lt 2000) {
            $l = $S[$Name].Result; $n++
            if ($null -eq $l) { $S[$Name] = $null; return }
            if ($l -match '^      Folder: (.+)$') { $S.Folder = $Matches[1] }
            elseif ($l -match '\[HEAD\] --- (.+?) ---' -and $S.Seen.Count -and $S.Total -eq -1) { $U.Now.Text = $(switch -Regex ($Matches[1]) { 'Manifest' { 'Making the evidence list with a SHA-256 value for each file' } 'Sealing' { 'Packing the evidence' } 'viewer' { 'Making the page to look at everything' } default { 'Writing the reports' } }) }
            elseif ($l -match '^\[4/4\]') { $U.Now.Text = 'Checking the kit again' }
            $S.Lines.Add($l); if ($S.Lines.Count -gt 400) { $S.Lines.RemoveRange(0, 200) }
            $S[$Name] = $Reader.ReadLineAsync()
        }
    }
    $Row = { param($i)
        $w1 = @($i.Reasons | Where-Object { $_.Kind -in 'fail', 'part', 'here' } | Select-Object -First 2 | ForEach-Object { $_.Text }) -join ' '
        $fix = @($i.Reasons | Where-Object { $_.Kind -in 'fail', 'part' -and $_.Fix } | Select-Object -First 1 | ForEach-Object { $_.Fix }) -join ''
        if ($i.Status -eq 'NotStarted') { $w1 = 'The collection stopped before it reached this item.'; $fix = '' }
        [PSCustomObject]@{ Name = $i.Name; State = $Word["$($i.Status)"]; Colour = $Colour["$($i.Status)"]; Note = $w1; NoteShown = $(if ($w1) { 'Visible' } else { 'Collapsed' })
            Fix = $fix; FixShown = $(if ($fix) { 'Visible' } else { 'Collapsed' }); Time = $(if ($i.DurationSec -ge 60) { "$([math]::Floor($i.DurationSec / 60)) min $([math]::Round($i.DurationSec % 60)) s" } elseif ($i.DurationSec) { "$([math]::Round($i.DurationSec, 1)) s" } else { '' }) }
    }
    $Progress = {
        $f = "$($S.Folder)\_collection_progress.state"
        if (-not $S.Folder -or -not [IO.File]::Exists($f)) {
            # The list is gone: the steps are over and the reports are being written.
            if ($S.Seen.Count -and $S.Total -ge 0 -and @([IO.Directory]::GetFiles($S.Folder, 'Collection_Report_*.json')).Count) { $S.Total = -1; $U.Bar.IsIndeterminate = $true; $U.Stop.Visibility = 'Hidden'; $U.RunTitle.Text = 'Finishing'; $U.Now.Text = 'Writing the reports'; $U.NowWhat.Text = 'The evidence is saved. It is now listed, hashed and packed.' }
            return
        }
        try {
            $r = New-Object IO.StreamReader ([IO.File]::Open($f, 'Open', 'Read', 'ReadWrite, Delete')); try { $d = $r.ReadToEnd() | ConvertFrom-Json } finally { $r.Dispose() }
        } catch { return }     # just being written, the next look gets it
        if (-not $d -or -not $d.Items) { return }
        # Asked for in this run: everything that was not left out from the start or taken over from the first collection.
        $Mine = @($d.Items | Where-Object { $_.Status -ne 'Skipped' -and -not $_.From })
        $Over = @($Mine | Where-Object { $_.Status -ne 'NotStarted' })
        foreach ($i in $Over) {
            $k = "$($i.Attempts) $($i.Status)"; if ($S.Seen[$i.Id] -eq $k -or $i.Id -eq $d.Current) { continue }
            $S.Seen[$i.Id] = $k; $U.Steps.Items.Insert(0, (& $Row $i))
        }
        $S.Total = $Mine.Count; $U.Bar.IsIndeterminate = $false; $U.Bar.Maximum = [math]::Max(1, $Mine.Count); $U.Bar.Value = $Over.Count
        $U.Count.Text = "$($Over.Count) of $($Mine.Count) steps done"
        $c = @($d.Items | Where-Object { $_.Id -eq $d.Current }) | Select-Object -First 1
        if ($c) { $U.Now.Text = $c.Name; $U.NowWhat.Text = "$($c.What)$(if ($c.Attempts -gt 1) { ' (second try)' })" }
        if (-not $S.Asked) { $U.Stop.IsEnabled = $true }
    }
    $Tile = { param($Number, $Text, $Colour1, [bool]$Last)
        $b = New-Object Windows.Controls.Border; $b.Padding = '18,12'; $b.BorderBrush = '#DDE3EC'; $b.BorderThickness = if ($Last) { '0' } else { '0,0,1,0' }
        $p = New-Object Windows.Controls.StackPanel; $n = New-Object Windows.Controls.TextBlock; $n.Text = "$Number"; $n.FontSize = 25; $n.FontWeight = 'SemiBold'; $n.Foreground = $Colour1
        $t = New-Object Windows.Controls.TextBlock; $t.Text = $Text; $t.FontSize = 13; $t.TextWrapping = 'Wrap'; [void]$p.Children.Add($n); [void]$p.Children.Add($t); $b.Child = $p; [void]$U.TileRow.Children.Add($b)
    }
    $Finish = {
        $Timer.Stop(); $S.Code = $S.Process.ExitCode; $S.Process.Dispose(); $S.Process = $null
        $d = if ($S.Folder -and [IO.Directory]::Exists($S.Folder)) { Read-CollectionReport $S.Folder }
        $S.Result = $d; $U.TileRow.Children.Clear(); $U.GapRows.Items.Clear()
        $Said = @($S.Lines | Where-Object { $_ -match '^\[!\] ' } | Select-Object -Last 1) -replace '^\[!\] ', ''
        foreach ($n in 'Tiles', 'Where', 'Gaps', 'Next', 'Report', 'More') { $U[$n].Visibility = 'Collapsed' }
        if ($d) {
            $c = $d.Counts; $Miss = $c.Failed + $c.NotStarted
            $U.Head.Text = if (-not $d.Complete) { 'The collection ended early.' } elseif ($c.NotStarted) { 'The collection was stopped.' } elseif ($Miss) { "$Miss item$(if ($Miss -gt 1) { 's' }) could not be collected." } elseif ($c.Partly) { "All items were collected, $($c.Partly) of them only partly." } else { 'Everything that was asked for was collected.' }
            $U.Sub.Text = "Case $($d.ChainOfCustody.CaseNumber), $($d.ChainOfCustody.Hostname), $([math]::Max(1, [math]::Round($S.Started.Elapsed.TotalMinutes))) min."
            & $Tile $c.Collected 'Collected' $Colour.Collected $false; & $Tile $c.Partly 'Partly' $Colour.Partly $false; & $Tile $Miss 'Failed or not started' $(if ($Miss) { $Colour.Failed } else { '#14213A' }) $false; & $Tile $c.NotHere 'Not on this computer' '#14213A' $false; & $Tile $c.Skipped 'Not asked for' '#14213A' $true
            foreach ($i in @($d.Items | Where-Object { $_.Status -in 'Failed', 'NotStarted' }) + @($d.Items | Where-Object { $_.Status -eq 'Partly' })) { [void]$U.GapRows.Items.Add((& $Row $i)) }
            $U.Folder.Text = $S.Folder
            $U.KitNote.Text = if ($S.Code -eq 13) { $Said } elseif ($S.Code -in 0, 2, 3 -and $KitId) { 'The kit was checked again after the collection. It is unchanged.' } elseif ($S.Code -eq 3) { 'The evidence is there, but it could not be packed into one file.' } else { '' }
            $U.KitNote.Foreground = if ($S.Code -eq 13) { '#B3261E' } else { '#526078' }; if ($S.Code -eq 13) { $U.Head.Text = 'The kit was changed while it ran.' }
            $U.KitNote.Visibility = if ($U.KitNote.Text) { 'Visible' } else { 'Collapsed' }
            $Again = @(Get-CollectionGap $d).Count
            $U.NextText.Text = $(if ($Again) { "Fix the cause of what is missing, then choose `"Collect missing items`".`n" }) + "Eject the drives. On your own computer, " + $(if ($KitId) { 'check them with Check-UsbKit.ps1 before you open anything, then ' }) + $(if ([IO.File]::Exists("$($S.Folder)\OPEN-RESULT.html")) { 'open OPEN-RESULT.html in the evidence folder. It shows everything that was collected.' } else { 'make the page to look at everything: hawk.ps1 view with the evidence folder.' })
            foreach ($n in 'Tiles', 'Where', 'Next') { $U[$n].Visibility = 'Visible' }
            if ($U.GapRows.Items.Count) { $U.Gaps.Visibility = 'Visible' }
            if (@([IO.Directory]::GetFiles($S.Folder, 'COLLECTION_REPORT_*.html')).Count) { $U.Report.Visibility = 'Visible' }
            if ($Again -and $S.Code -ne 13) { $U.More.Visibility = 'Visible' }
        } elseif ($S.Code -eq 0) {
            $U.Head.Text = 'Nothing is missing.'; $U.Sub.Text = 'The last collection of this computer has nothing that can be collected again.'
        } else {
            $U.Head.Text = 'Nothing was collected.'; $U.Sub.Text = if ($Said) { "$Said" } else { (@($S.Lines | Where-Object { "$_".Trim() } | Select-Object -Last 4) -join ' ') + " (code $($S.Code))" }
            $U.More.Content = 'Back'; $U.More.Visibility = 'Visible'
        }
        & $Show 'Done'; [void]$U.Close.Focus(); [void]$W.Activate()
    }

    $Timer = New-Object Windows.Threading.DispatcherTimer; $Timer.Interval = [TimeSpan]::FromMilliseconds(700)
    $Timer.Add_Tick({
        try {
            & $Drain 'Out' $S.Process.StandardOutput; & $Drain 'Err' $S.Process.StandardError
            $U.Clock.Text = $S.Started.Elapsed.ToString('hh\:mm\:ss')
            & $Progress
            if ($S.Process.HasExited -and -not $S.Out -and -not $S.Err) { & $Finish }
        } catch { $S.Lines.Add("$_"); if (-not $S.Process) { $Timer.Stop() } }
    })
    foreach ($n in 'quick', 'full', 'memory', 'everything', 'again') { $U[$n].Add_Checked({ & $Check }) }
    foreach ($n in 'CaseBox', 'NameBox') { $U[$n].Add_TextChanged({ & $Check }) }
    foreach ($n in 'P1', 'P2') { $U[$n].Add_PasswordChanged({ & $Check }) }
    $U.Secrets.Add_Click({ $U.Passwords.Visibility = if ($U.Secrets.IsChecked) { 'Visible' } else { 'Collapsed' }; & $Check })
    $U.Secrets.Add_Unchecked({ $U.Passwords.Visibility = 'Collapsed' })
    $U.Place.Add_DropDownOpened({ & $Places })           # a drive may have been connected meanwhile
    $U.Place.Add_SelectionChanged({ & $Check })
    $U.Other.Add_Click({
        Add-Type -AssemblyName System.Windows.Forms
        $b = New-Object Windows.Forms.FolderBrowserDialog; $b.Description = 'Folder for the evidence. Not on the Windows drive.'
        if ($b.ShowDialog() -eq 'OK') {
            if ($b.SelectedPath -like '\\*' -or [IO.Path]::GetPathRoot($b.SelectedPath) -eq [IO.Path]::GetPathRoot($env:SystemRoot) -or (New-Object IO.DriveInfo $b.SelectedPath.Substring(0, 1)).DriveType -eq 'Network') { [void](Show-HawkMessage 'Choose a folder on another drive. Not on the Windows drive: that can destroy deleted files. Not on the network.') }
            else { & $Places $b.SelectedPath; & $Check }
        }
    })
    $U.Start.Add_Click({ & $Check; if ($S.Ready -and -not $S.Process) { try { & $Begin } catch { $S.Process = $null; & $Show 'Setup'; [void](Show-HawkMessage "The collection could not be started. $_") } } })
    $U.Stop.Add_Click({
        if ($S.Asked -or (Show-HawkMessage 'Stop after the step that is running? What is saved stays, and the reports are still written. The rest can be collected later with "Missing items again".' 'YesNo') -ne 'Yes') { return }
        try { [IO.File]::WriteAllText("$($S.Folder)\_stop", 'x'); $S.Asked = $true; $U.Stop.IsEnabled = $false; $U.Stop.Content = 'Stopping'; $U.RunTitle.Text = 'Stopping after this step' } catch { [void](Show-HawkMessage "Could not stop: $_") }
    })
    $U.Report.Add_Click({
        if ((Show-HawkMessage 'This opens the browser, which writes to this computer. The important points are already on this page. Open the report here?' 'YesNo') -eq 'Yes') { foreach ($f in @([IO.Directory]::GetFiles($S.Folder, 'COLLECTION_REPORT_*.html')) | Select-Object -First 1) { Start-Process -FilePath $f } }
    })
    $U.More.Add_Click({ if ($S.Result) { $U.again.IsChecked = $true }; $U.More.Content = 'Collect missing items'; & $Places; & $Check; & $Show 'Setup' })
    $U.Close.Add_Click({ $W.Close() })
    $W.Add_Closing({ param($o, $e) if ($S.Process) { $e.Cancel = $true; [void](Show-HawkMessage 'The collection is still running. Use "Stop after this step" first, so that the evidence is complete and sealed.') } })
    # The console starts minimized, and Windows gives that to the first window too.
    $W.Add_ContentRendered({ $W.WindowState = 'Normal'; [void]$W.Activate(); [void]$U.CaseBox.Focus() })

    & $Places $Evidence; & $Check; & $Show 'Setup'
    [void]$W.ShowDialog()
    if ($S.Code -ge 0) { $S.Code } else { 0 }
}
