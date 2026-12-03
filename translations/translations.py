# -*- coding: utf-8 -*-
# Chinese (Simplified) and Japanese translations of WinRoute's UI and log texts.
# Fill the .ts files with:  python translations/translations.py
# (run "cmake --build build --target update_translations" first to pick up new source texts)
#
# Keys are the English source texts exactly as they appear in the code.
# Placeholders (%1, %2, ...), HTML tags and "&" accelerators must be kept.

T = {
    # ---- chains ----
    "Chain Type": ("代理链类型", "チェーンの種類"),
    "Simple Chain": ("简单链", "シンプルチェーン"),
    "Connection to a remote host will be performed sequentially from one proxy server to another.":
        ("依次经过链中的每个代理服务器连接到远程主机。", "チェーン内のプロキシサーバーを順番に経由してリモートホストに接続します。"),
    "Redundancy": ("冗余", "冗長化"),
    "If the first proxy fails, the next one will be used, etc.":
        ("第一个代理失败时使用下一个，依此类推。", "最初のプロキシが失敗した場合は次のプロキシを使用します。"),
    "Options...": ("选项...", "オプション..."),
    "Load Balancing": ("负载均衡", "負荷分散"),
    "Each connection will be made through a random proxy from the list.":
        ("每个连接随机使用列表中的一个代理。", "接続ごとにリストからランダムにプロキシを選択します。"),
    "Use the same proxy for the same process PID": ("同一进程 PID 使用同一个代理", "同じプロセス PID には同じプロキシを使用する"),
    "Redundancy Options": ("冗余选项", "冗長化オプション"),
    "Recheck failed proxy each (sec.):": ("重新检测失败代理的间隔（秒）：", "失敗したプロキシの再確認間隔（秒）："),
    "Connect directly if all proxies fail": ("所有代理都失败时直接连接", "すべてのプロキシが失敗した場合は直接接続する"),
    "Reset Fail Status for All Proxies": ("重置所有代理的失败状态", "すべてのプロキシの失敗状態をリセット"),
    "Connection to proxy timeout (sec.):": ("连接代理超时（秒）：", "プロキシへの接続タイムアウト（秒）："),

    # ---- connections list ----
    "Closed": ("已关闭", "切断済み"),
    "Connecting": ("正在连接", "接続中"),
    "Error : %1": ("错误：%1", "エラー：%1"),
    "%1 (pid %2)": ("%1（PID %2）", "%1（PID %2）"),
    "Application": ("应用程序", "アプリケーション"),
    "Target": ("目标", "接続先"),
    "Protocol": ("协议", "プロトコル"),
    "Time/Status": ("时间/状态", "時間/状態"),
    "Rule : Proxy": ("规则 : 代理", "ルール : プロキシ"),
    "Sent": ("已发送", "送信"),
    "Received": ("已接收", "受信"),

    # ---- DNS client ----
    "resolver is not available": ("解析器不可用", "リゾルバーを利用できません"),
    "no DNS servers configured": ("未配置 DNS 服务器", "DNS サーバーが設定されていません"),
    "host not found": ("找不到主机", "ホストが見つかりません"),
    "DNS error %1": ("DNS 错误 %1", "DNS エラー %1"),
    "DNS request timed out": ("DNS 请求超时", "DNS 要求がタイムアウトしました"),

    # ---- advanced dialogs ----
    "Profile Passwords Encryption": ("配置文件密码加密", "プロファイルのパスワード暗号化"),
    "To provide additional security WinRoute can store proxy passwords in the profile file in encrypted form.":
        ("为提高安全性，WinRoute 可以将代理密码加密后保存在配置文件中。", "セキュリティを高めるため、WinRoute はプロキシのパスワードを暗号化してプロファイルに保存できます。"),
    "Please choose one of the following modes:": ("请选择以下一种模式：", "次のいずれかのモードを選択してください："),
    "Disabled": ("禁用", "無効"),
    "Passwords are saved in plain text. Proxy passwords can be used by everyone who has access to the profile file.":
        ("密码以明文保存。任何能访问配置文件的人都能使用代理密码。", "パスワードは平文で保存されます。プロファイルにアクセスできる人は誰でもプロキシのパスワードを使用できます。"),
    "Basic": ("基本", "基本"),
    "Encryption with a WinRoute static key. Proxy passwords can be used by everyone who opens the profile with WinRoute.":
        ("使用 WinRoute 固定密钥加密。任何用 WinRoute 打开该配置文件的人都能使用代理密码。", "WinRoute の固定キーで暗号化します。WinRoute でプロファイルを開く人は誰でもプロキシのパスワードを使用できます。"),
    "Current user account": ("当前用户账户", "現在のユーザーアカウント"),
    "Encryption using current user login credentials. Only current user can access proxy passwords.":
        ("使用当前用户的登录凭据加密。只有当前用户能访问代理密码。", "現在のユーザーのログオン資格情報で暗号化します。現在のユーザーだけがプロキシのパスワードにアクセスできます。"),
    "Profile master password": ("配置文件主密码", "プロファイルのマスターパスワード"),
    "Encryption with a profile master password (not supported).": ("使用配置文件主密码加密（暂不支持）。", "プロファイルのマスターパスワードで暗号化します（未対応）。"),
    "HTTP Proxy Servers Support": ("HTTP 代理服务器支持", "HTTP プロキシサーバーのサポート"),
    "HTTP Proxy Servers": ("HTTP 代理服务器", "HTTP プロキシサーバー"),
    "Enable HTTP proxy servers support": ("启用 HTTP 代理服务器支持", "HTTP プロキシサーバーのサポートを有効にする"),
    "When this option is enabled you can add HTTP proxy servers at the Upstream Proxies dialog.":
        ("启用此选项后，可以在“上游代理”对话框中添加 HTTP 代理服务器。", "このオプションを有効にすると、「上流プロキシ」ダイアログで HTTP プロキシサーバーを追加できます。"),
    "WARNING": ("警告", "警告"),
    "HTTP proxy server can only be used for HTTP connections (web browsers and etc). WinRoute talks to HTTP proxies with CONNECT requests.":
        ("HTTP 代理服务器只能用于 HTTP 连接（网页浏览器等）。WinRoute 使用 CONNECT 请求与 HTTP 代理通信。", "HTTP プロキシサーバーは HTTP 接続（Web ブラウザーなど）にのみ使用できます。WinRoute は CONNECT 要求で HTTP プロキシと通信します。"),
    "Not to be confused with HTTPS connections and HTTPS proxy servers!":
        ("请不要与 HTTPS 连接和 HTTPS 代理服务器混淆！", "HTTPS 接続や HTTPS プロキシサーバーと混同しないでください！"),
    "Services and other users": ("服务和其他用户", "サービスと他のユーザー"),
    "Info": ("说明", "情報"),
    "Normally WinRoute processes connections for the current user only. You can change this behavior if needed.":
        ("默认情况下 WinRoute 只处理当前用户的连接。如有需要可以更改此行为。", "通常、WinRoute は現在のユーザーの接続のみを処理します。必要に応じてこの動作を変更できます。"),
    "Note: these options only affect TCP and UDP. ICMP traffic, such as ping and tracert, cannot be routed through a proxy regardless of this setting.":
        ("注意：这些选项只对 TCP 和 UDP 生效。ICMP 流量（如 ping、tracert）无论此设置如何都无法经由代理转发。", "注意：これらのオプションは TCP と UDP にのみ有効です。ICMP トラフィック（ping や tracert など）は、この設定に関わらずプロキシ経由で転送できません。"),
    "Additional WinRoute targets": ("WinRoute 额外处理的对象", "WinRoute の追加対象"),
    "Applications run by other users on this computer": ("此计算机上其他用户运行的应用程序", "このコンピューターで他のユーザーが実行するアプリケーション"),
    "Windows services and other system processes": ("Windows 服务和其他系统进程", "Windows サービスとその他のシステムプロセス"),

    # ---- engine / driver ----
    "Local relay is listening on port %1": ("本地中继正在监听端口 %1", "ローカルリレーはポート %1 で待ち受けています"),
    "Cannot load %1 (error %2)": ("无法加载 %1（错误 %2）", "%1 を読み込めません（エラー %2）"),
    "nfapi.dll is missing exports: ": ("nfapi.dll 缺少导出函数：", "nfapi.dll にエクスポートがありません："),
    " (the C API build is required)": ("（需要 C API 版本）", "（C API 版が必要です）"),
    "success": ("成功", "成功"),
    "failed to open the driver": ("无法打开驱动", "ドライバーを開けません"),
    "invalid endpoint id": ("无效的端点 ID", "無効なエンドポイント ID"),
    "not initialized": ("未初始化", "初期化されていません"),
    "driver I/O error": ("驱动 I/O 错误", "ドライバーの I/O エラー"),
    "reboot required": ("需要重启", "再起動が必要です"),
    "status %1": ("状态 %1", "状態 %1"),
    "Windows DNS cache flushed": ("已清空 Windows DNS 缓存", "Windows の DNS キャッシュを消去しました"),
    "Driver file %1 was not found": ("找不到驱动文件 %1", "ドライバーファイル %1 が見つかりません"),
    "Cannot copy the driver to %1 (error %2)": ("无法将驱动复制到 %1（错误 %2）", "ドライバーを %1 にコピーできません（エラー %2）"),
    "Cannot register the driver: %1": ("无法注册驱动：%1", "ドライバーを登録できません：%1"),
    "Network driver %1 installed": ("已安装网络驱动 %1", "ネットワークドライバー %1 をインストールしました"),
    "Cannot add driver rule (%1): %2": ("无法添加驱动规则（%1）：%2", "ドライバーのルールを追加できません（%1）：%2"),
    "Administrator rights are required to control the network driver": ("控制网络驱动需要管理员权限", "ネットワークドライバーの制御には管理者権限が必要です"),
    "Cannot connect to the network driver %1: %2": ("无法连接网络驱动 %1：%2", "ネットワークドライバー %1 に接続できません：%2"),
    "%1 - %2 error : unknown fake DNS address, the name was resolved before WinRoute started":
        ("%1 - %2 错误：未知的虚拟 DNS 地址，该域名是在 WinRoute 启动前解析的", "%1 - %2 エラー：不明な仮想 DNS アドレスです。この名前は WinRoute の起動前に解決されました"),
    "%1 - %2 matching %3 rule : blocked": ("%1 - %2 匹配规则 %3：已阻止", "%1 - %2 ルール %3 に一致：ブロック"),
    "%1 - %2 matching %3 rule : direct connection": ("%1 - %2 匹配规则 %3：直接连接", "%1 - %2 ルール %3 に一致：直接接続"),
    "%1 - %2 is a proxy server; connecting directly to prevent a connection loop":
        ("%1 - %2 是代理服务器，为防止连接环路改为直接连接", "%1 - %2 はプロキシサーバーです。接続ループを防ぐため直接接続します"),
    "%1 - %2 error : IPv6 relay is not available, connecting directly":
        ("%1 - %2 错误：IPv6 中继不可用，改为直接连接", "%1 - %2 エラー：IPv6 リレーを利用できないため直接接続します"),
    "DNS %1 resolved through proxy as %2": ("DNS %1 通过代理解析为 %2", "DNS %1 をプロキシ経由で %2 として解決しました"),
    "Cannot uninstall the network driver: %1": ("无法卸载网络驱动：%1", "ネットワークドライバーをアンインストールできません：%1"),
    "Cannot install the network driver: %1": ("无法安装网络驱动：%1", "ネットワークドライバーをインストールできません：%1"),
    "Cannot open the service manager (error %1)": ("无法打开服务管理器（错误 %1）", "サービスマネージャーを開けません（エラー %1）"),
    "Cannot open the driver service (error %1)": ("无法打开驱动服务（错误 %1）", "ドライバーのサービスを開けません（エラー %1）"),
    "Cannot delete the driver service (error %1)": ("无法删除驱动服务（错误 %1）", "ドライバーのサービスを削除できません（エラー %1）"),
    "The driver could not be stopped; it will be removed after a reboot": ("无法停止驱动，将在重启后删除", "ドライバーを停止できませんでした。再起動後に削除されます"),
    "Cannot restart the driver service (error %1)": ("无法重启驱动服务（错误 %1）", "ドライバーのサービスを再起動できません（エラー %1）"),
    "Restarting the network driver to recover from an unclean shutdown": ("正在重启网络驱动以从非正常关闭中恢复", "異常終了から復旧するためにネットワークドライバーを再起動しています"),
    "Cannot delete %1 (error %2)": ("无法删除 %1（错误 %2）", "%1 を削除できません（エラー %2）"),

    # ---- language ----
    "System Default": ("跟随系统", "システムの既定"),
    "Language": ("语言", "言語"),
    "&Language": ("语言(&L)", "言語(&L)"),
    "The new language will be used after WinRoute restarts.\n\nRestart WinRoute now?":
        ("新语言将在 WinRoute 重启后生效。\n\n现在重启 WinRoute 吗？", "新しい言語は WinRoute の再起動後に適用されます。\n\n今すぐ WinRoute を再起動しますか？"),

    # ---- main window ----
    "Welcome to WinRoute v%1": ("欢迎使用 WinRoute v%1", "WinRoute v%1 へようこそ"),
    "%1 active connections": ("%1 个活动连接", "アクティブな接続 %1 件"),
    "0 active connections": ("0 个活动连接", "アクティブな接続 0 件"),
    "&New Profile": ("新建配置文件(&N)", "新しいプロファイル(&N)"),
    "&Save Profile As...": ("配置文件另存为(&S)...", "名前を付けてプロファイルを保存(&S)..."),
    "&Manage Profiles...": ("管理配置文件(&M)...", "プロファイルの管理(&M)..."),
    "&Import Profile...": ("导入配置文件(&I)...", "プロファイルのインポート(&I)..."),
    "&Export Profile...": ("导出配置文件(&E)...", "プロファイルのエクスポート(&E)..."),
    "Initiali&ze Configuration...": ("初始化配置(&Z)...", "設定を初期化(&Z)..."),
    "Delete all profiles and restart with a clean default configuration":
        ("删除所有配置文件并以干净的默认配置重启", "すべてのプロファイルを削除し、クリーンな既定の設定で再起動します"),
    "Initialize Configuration": ("初始化配置", "設定の初期化"),
    "This deletes all WinRoute profiles (proxies and rules) and restarts "
    "WinRoute with a clean default configuration.\n\nThis cannot be undone. Continue?":
        ("这将删除所有 WinRoute 配置文件（代理与规则），并以干净的默认配置重启 WinRoute。\n\n此操作无法撤销。是否继续？",
         "すべての WinRoute プロファイル（プロキシとルール）を削除し、クリーンな既定の設定で WinRoute を再起動します。\n\nこの操作は元に戻せません。続行しますか？"),
    "Configuration initialized; restarting WinRoute":
        ("配置已初始化，正在重启 WinRoute", "設定を初期化しました。WinRoute を再起動します"),
    "Import Proxifier Profile": ("导入 Proxifier 配置文件", "Proxifier プロファイルのインポート"),
    "A Proxifier profile was found at\n%1\n\nImport it into WinRoute?":
        ("在以下位置发现 Proxifier 配置文件：\n%1\n\n要将其导入 WinRoute 吗？",
         "次の場所に Proxifier プロファイルが見つかりました：\n%1\n\nWinRoute にインポートしますか？"),
    "Imported Proxifier profile %1": ("已导入 Proxifier 配置文件 %1", "Proxifier プロファイル %1 をインポートしました"),
    "Migrated profile %1 to the new format":
        ("已将配置文件 %1 迁移到新格式", "プロファイル %1 を新しい形式に移行しました"),
    "Cannot migrate profile %1: %2": ("无法迁移配置文件 %1：%2", "プロファイル %1 を移行できません：%2"),
    "&Autostart": ("开机自动启动(&A)", "自動起動(&A)"),
    "Start WinRoute automatically when Windows starts for the current user":
        ("当前用户登录 Windows 时自动启动 WinRoute", "現在のユーザーが Windows にサインインしたときに WinRoute を自動的に起動します"),
    "&Close WinRoute Window": ("关闭 WinRoute 窗口(&C)", "WinRoute ウィンドウを閉じる(&C)"),
    "E&xit": ("退出(&X)", "終了(&X)"),
    "&Upstream Proxies...": ("上游代理(&U)...", "上流プロキシ(&U)..."),
    "Configure upstream proxy servers": ("配置上游代理服务器", "上流プロキシサーバーを設定します"),
    "Proxification &Rules...": ("代理规则(&R)...", "プロキシ化ルール(&R)..."),
    "Edit proxification rules": ("编辑代理规则", "プロキシ化ルールを編集します"),
    "&Name Resolution...": ("域名解析(&N)...", "名前解決(&N)..."),
    "Change the way WinRoute handles host name resolution": ("更改 WinRoute 处理主机名解析的方式", "WinRoute のホスト名解決の方法を変更します"),
    "&HTTP Proxy Servers...": ("HTTP 代理服务器(&H)...", "HTTP プロキシサーバー(&H)..."),
    "&Services and Other Users...": ("服务和其他用户(&S)...", "サービスと他のユーザー(&S)..."),
    "Handle &Direct Connections": ("处理直接连接(&D)", "直接接続を処理する(&D)"),
    "Display and handle connections that are established directly": ("显示并处理直接建立的连接", "直接確立される接続も表示して処理します"),
    "Connection &Loop Detection": ("连接环路检测(&L)", "接続ループの検出(&L)"),
    "Connect directly to proxy servers, and let a proxy program running on this computer connect directly, to prevent infinite connection loops":
        ("直接连接代理服务器，并让本机运行的代理程序直接连接，防止无限连接环路",
         "無限の接続ループを防ぐため、プロキシサーバーには直接接続し、このコンピューターで動くプロキシプログラムも直接接続させます"),
    "%1 (PID %2) is the proxy server at %3; its connections go directly to prevent a connection loop":
        ("%1（PID %2）是代理服务器 %3 的程序，它的连接直接发出，以防止连接环路",
         "%1（PID %2）はプロキシサーバー %3 のプログラムです。接続ループを防ぐため、その接続は直接送ります"),
    "&Passwords Encryption...": ("密码加密(&P)...", "パスワードの暗号化(&P)..."),
    "&Disconnect": ("断开连接(&D)", "切断(&D)"),
    "Disconnect": ("断开连接", "切断"),
    "Disconnect selected connection": ("断开所选连接", "選択した接続を切断します"),
    "&End Process": ("结束进程(&E)", "プロセスの終了(&E)"),
    "Terminate parent process of the selected connection": ("结束所选连接所属的进程", "選択した接続の親プロセスを終了します"),
    "&Create Rule for this Application...": ("为此应用程序创建规则(&C)...", "このアプリケーションのルールを作成(&C)..."),
    "Create &Rule...": ("创建规则(&R)...", "ルールを作成(&R)..."),
    "Create &Rule for this Application...": ("为此应用程序创建规则(&R)...", "このアプリケーションのルールを作成(&R)..."),
    "Create &Rule for these Applications...": ("为这些应用程序创建规则(&R)...", "これらのアプリケーションのルールを作成(&R)..."),
    "Create &Rule for this Target...": ("为此目标创建规则(&R)...", "この接続先のルールを作成(&R)..."),
    "Create &Rule for these Targets...": ("为这些目标创建规则(&R)...", "これらの接続先のルールを作成(&R)..."),
    "Copy &All": ("全部复制(&A)", "すべてコピー(&A)"),
    "&Copy": ("复制(&C)", "コピー(&C)"),
    "Select A&ll": ("全选(&L)", "すべて選択(&L)"),
    "Clea&r": ("清除(&R)", "クリア(&R)"),
    "Icon in the System &Tray": ("在系统托盘显示图标(&T)", "システムトレイにアイコンを表示(&T)"),
    "Show WinRoute icon in the System Tray and hide the main window when closed":
        ("在系统托盘显示 WinRoute 图标，关闭主窗口时隐藏到托盘", "システムトレイに WinRoute のアイコンを表示し、閉じたときはメインウィンドウを隠します"),
    "&Toolbar": ("工具栏(&T)", "ツールバー(&T)"),
    "&Status Bar": ("状态栏(&S)", "ステータスバー(&S)"),
    "Proxy &Checker...": ("代理检测(&C)...", "プロキシチェッカー(&C)..."),
    "Test proxy servers": ("测试代理服务器", "プロキシサーバーをテストします"),
    "&About WinRoute...": ("关于 WinRoute(&A)...", "WinRoute について(&A)..."),
    "&Did You Know?...": ("你知道吗(&D)...", "ご存じですか(&D)..."),
    "Tips for recovering if WinRoute stops working correctly":
        ("WinRoute 工作异常时的自救提示", "WinRoute が正しく動作しなくなったときの復旧のヒント"),
    "Did You Know?": ("你知道吗", "ご存じですか"),
    "<h3>Did you know?</h3>"
    "<p>If WinRoute stops working correctly &mdash; no internet access, host names "
    "resolving to <code>198.18.x.x</code>, or proxies behaving unexpectedly &mdash; "
    "you can usually fix it in one step:</p>"
    "<p>Open <b>File &rsaquo; Initialize Configuration&hellip;</b> to clear the "
    "configuration and restart with clean defaults.</p>"
    "<p>After an upgrade your old profile is migrated automatically and its "
    "name-resolution settings are reset to safe values; if anything still looks "
    "wrong, <b>Initialize Configuration</b> resolves it.</p>":
        ("<h3>你知道吗？</h3>"
         "<p>如果 WinRoute 工作异常——无法上网、域名被解析到 <code>198.18.x.x</code>、"
         "或代理行为不符合预期——通常可以一步恢复：</p>"
         "<p>打开 <b>文件 &rsaquo; 初始化配置&hellip;</b>，清空配置并以干净的默认设置重启。</p>"
         "<p>升级后你的旧配置已自动迁移，名称解析设置也已重置为安全值；若仍有异常，"
         "用 <b>初始化配置</b> 即可解决。</p>",
         "<h3>ご存じですか？</h3>"
         "<p>WinRoute が正しく動作しなくなった場合 &mdash; インターネットに接続できない、"
         "ホスト名が <code>198.18.x.x</code> に解決される、プロキシの挙動がおかしいなど "
         "&mdash; 多くは一手順で修復できます：</p>"
         "<p><b>ファイル &rsaquo; 設定を初期化&hellip;</b> を開き、設定を消去してクリーンな"
         "既定の状態で再起動します。</p>"
         "<p>アップグレード後、古いプロファイルは自動的に移行され、名前解決の設定も安全な値に"
         "リセットされます。それでも問題が残る場合は <b>設定を初期化</b> で解決します。</p>"),
    "&File": ("文件(&F)", "ファイル(&F)"),
    "&Load Profile": ("加载配置文件(&L)", "プロファイルの読み込み(&L)"),
    "&Profile": ("配置文件(&P)", "プロファイル(&P)"),
    "&Advanced": ("高级(&A)", "詳細設定(&A)"),
    "&Log": ("日志(&L)", "ログ(&L)"),
    "L&og Level": ("日志级别(&O)", "ログレベル(&O)"),
    "&Errors Only": ("仅错误(&E)", "エラーのみ(&E)"),
    "&Normal": ("普通(&N)", "標準(&N)"),
    "&Verbose": ("详细(&V)", "詳細(&V)"),
    "&Debug": ("调试(&D)", "デバッグ(&D)"),
    "Log to &File": ("写入日志文件(&F)", "ファイルにログを記録(&F)"),
    "&Disabled": ("禁用(&D)", "無効(&D)"),
    "De&bug": ("调试(&B)", "デバッグ(&B)"),
    "Writing log to ": ("日志写入到 ", "ログの書き込み先："),
    "&Font Size": ("字体大小(&F)", "フォントサイズ(&F)"),
    "&Small": ("小(&S)", "小(&S)"),
    "&Medium": ("中(&M)", "中(&M)"),
    "&Large": ("大(&L)", "大(&L)"),
    "&View": ("视图(&V)", "表示(&V)"),
    "&Refresh Rate": ("刷新频率(&R)", "更新間隔(&R)"),
    "&Fast": ("快(&F)", "速い(&F)"),
    "&Slow": ("慢(&S)", "遅い(&S)"),
    "&Tools": ("工具(&T)", "ツール(&T)"),
    "&Help": ("帮助(&H)", "ヘルプ(&H)"),
    "Toolbar": ("工具栏", "ツールバー"),
    "Upstream Proxies": ("上游代理", "上流プロキシ"),
    # toolbar button tooltips (feature descriptions shown on hover)
    "Set up the upstream SOCKS/HTTPS proxies this machine routes traffic through, and chain them together.":
        ("设置本机转发流量所经过的上游代理(SOCKS/HTTPS)，并可将它们组成代理链。",
         "このマシンがトラフィックを転送する上流プロキシ（SOCKS/HTTPS）を設定し、チェーンにまとめられます。"),
    "Decide how each connection is handled — direct, a proxy, a chain or blocked — by target, port and application.":
        ("按目标、端口和程序，决定每条连接走直连、代理、代理链还是阻止。",
         "宛先・ポート・アプリケーションごとに、各接続を直接／プロキシ／チェーン／ブロックのいずれにするか決めます。"),
    "Choose how host names are resolved: locally or through the proxy.":
        ("选择主机名的解析方式：本地解析或通过代理解析。",
         "ホスト名の解決方法を選びます：ローカルまたはプロキシ経由。"),
    "Test whether proxy servers are reachable and how fast they respond.":
        ("测试代理服务器是否可连接、响应有多快。",
         "プロキシサーバーに接続できるか、応答がどれくらい速いかをテストします。"),
    "Let other machines use this computer as an HTTP or SOCKS5 proxy to reach the network.":
        ("让其他机器把本机当作 HTTP 或 SOCKS5 代理，经本机访问网络。",
         "他のマシンがこのコンピューターを HTTP または SOCKS5 プロキシとして使い、ネットワークにアクセスできるようにします。"),
    "Proxification Rules": ("代理规则", "プロキシ化ルール"),
    "Name Resolution": ("域名解析", "名前解決"),
    "Proxy Checker": ("代理检测", "プロキシチェッカー"),
    "Connections": ("连接", "接続"),
    "Traffic": ("流量", "トラフィック"),
    "Statistics": ("统计", "統計"),

    # ---- packet capture ----
    "Capture": ("抓包", "キャプチャ"),
    "Packet Capture": ("抓包", "パケットキャプチャ"),
    "Packet &Capture": ("抓包(&C)", "パケットキャプチャ(&C)"),
    "Capture and inspect the traffic going through WinRoute":
        ("抓取并查看经过 WinRoute 的流量", "WinRoute を通る通信をキャプチャして確認します"),
    "Capture the traffic going through WinRoute and inspect it, with optional HTTPS decryption.":
        ("抓取经过 WinRoute 的流量并查看，可选对 HTTPS 解密。",
         "WinRoute を通る通信をキャプチャして確認します。HTTPS の復号も選べます。"),
    "Start": ("开始", "開始"),
    "Pause": ("暂停", "一時停止"),
    "Clear": ("清空", "クリア"),
    "Export...": ("导出...", "エクスポート..."),
    "Filter...": ("过滤...", "フィルター..."),
    "Capture Filter": ("抓包过滤", "キャプチャフィルター"),
    "Capture Rule": ("抓包规则", "キャプチャルール"),
    "Capture:": ("抓取:", "キャプチャ:"),
    "Everything": ("全部", "すべて"),
    "On": ("启用", "有効"),
    "Ports": ("端口", "ポート"),
    "Only connections matching a rule (whitelist)": ("仅匹配规则的连接(白名单)", "ルールに一致する接続のみ(ホワイトリスト)"),
    "All except connections matching a rule (blacklist)": ("匹配规则之外的全部(黑名单)", "ルールに一致する接続以外すべて(ブラックリスト)"),
    "The rule matches when every field you fill in matches; leave a field blank to ignore it. Uses the same syntax as rules.":
        ("当你填写的每个字段都匹配时,该规则才算命中;留空的字段不作限制。语法与规则相同。",
         "入力した各フィールドがすべて一致したとき、ルールが命中とみなされます。空欄のフィールドは条件にしません。ルールと同じ書式です。"),
    "Only connections that match (whitelist)": ("仅匹配的连接(白名单)", "一致する接続のみ(ホワイトリスト)"),
    "All except connections that match (blacklist)": ("匹配之外的全部(黑名单)", "一致する接続以外すべて(ブラックリスト)"),
    "chrome.exe; firefox.exe": ("chrome.exe; firefox.exe", "chrome.exe; firefox.exe"),
    "*.example.com; 10.0.0.0-10.255.255.255": ("*.example.com; 10.0.0.0-10.255.255.255", "*.example.com; 10.0.0.0-10.255.255.255"),
    "80; 443; 8000-9000": ("80; 443; 8000-9000", "80; 443; 8000-9000"),
    "Applications:": ("应用程序:", "アプリケーション:"),
    "Target hosts:": ("目标主机:", "接続先ホスト:"),
    "Ports:": ("端口:", "ポート:"),
    "A connection matches when every field you fill in matches; leave a field blank to ignore it. Uses the same syntax as rules.":
        ("当你填写的每个字段都匹配时,该连接才算匹配;留空的字段不作限制。语法与规则相同。",
         "入力した各フィールドがすべて一致したとき、その接続が一致とみなされます。空欄のフィールドは条件にしません。ルールと同じ書式です。"),
    "Capturing records the traffic going through WinRoute, and with HTTPS decryption on it can include plaintext such as passwords. It all stays on this computer; take care when exporting or sharing a capture.":
        ("抓包会记录经过 WinRoute 的流量，开启 HTTPS 解密后还可能包含密码等明文。所有内容只保存在本机；导出或分享抓包时请注意。",
         "キャプチャは WinRoute を通る通信を記録し、HTTPS 復号を有効にするとパスワードなどの平文を含むことがあります。すべてこの PC 内にのみ保存されます。エクスポートや共有の際はご注意ください。"),
    "Application": ("应用程序", "アプリケーション"),
    "Target": ("目标", "接続先"),
    "Protocol": ("协议", "プロトコル"),
    "Sent": ("发送", "送信"),
    "Received": ("接收", "受信"),
    "Time": ("时间", "時刻"),
    "Status": ("状态", "状態"),
    "Running": ("运行中", "実行中"),
    "Ended": ("已结束", "終了済み"),
    "Open": ("进行中", "通信中"),
    "Truncated": ("已截断", "切り詰め"),
    "Decrypted from HTTPS": ("由 HTTPS 解密", "HTTPS から復号"),
    "%1  %2  (%3 sent, %4 received)%5\n":
        ("%1  %2  (发送 %3，接收 %4)%5\n", "%1  %2  (送信 %3、受信 %4)%5\n"),
    "  [decrypted]": ("  [已解密]", "  [復号済み]"),
    "\n[%1 bytes of binary body]\n": ("\n[%1 字节二进制内容]\n", "\n[%1 バイトのバイナリ本文]\n"),
    "--> client to server\n": ("--> 客户端到服务器\n", "--> クライアントからサーバーへ\n"),
    "<-- server to client\n": ("<-- 服务器到客户端\n", "<-- サーバーからクライアントへ\n"),
    "... (%1 more bytes)\n": ("... (还有 %1 字节)\n", "... (さらに %1 バイト)\n"),
    "Answered locally": ("本地应答", "ローカルで応答"),
    "WinRoute answered this query with a placeholder address; the proxy resolves the real name":
        ("WinRoute 用占位地址应答了这个查询，真实域名由代理解析",
         "WinRoute がこの問い合わせにプレースホルダーのアドレスで応答しました。実際の名前はプロキシが解決します"),
    "    (no records)\n": ("    (无记录)\n", "    (レコードなし)\n"),
    "WinRoute answered with a placeholder address (resolve host names through the proxy): the proxy looks up the real name when the connection is made.\n\n":
        ("WinRoute 用占位地址做了应答（通过代理解析主机名）：建立连接时由代理解析真实域名。\n\n",
         "WinRoute がプレースホルダーのアドレスで応答しました（プロキシ経由でホスト名を解決）。接続時にプロキシが実際の名前を解決します。\n\n"),
    "--> query  %1\n": ("--> 查询  %1\n", "--> 問い合わせ  %1\n"),
    "<-- answer  %1\n": ("<-- 应答  %1\n", "<-- 応答  %1\n"),
    "--> %1 bytes  %2\n": ("--> %1 字节  %2\n", "--> %1 バイト  %2\n"),
    "<-- %1 bytes  %2\n": ("<-- %1 字节  %2\n", "<-- %1 バイト  %2\n"),
    "(later datagrams were not kept: the per-connection limit was reached)\n":
        ("（后续数据报未保留：已达到单个连接的上限）\n", "（以降のデータグラムは保持されていません：接続ごとの上限に達しました）\n"),
    "Export Capture": ("导出抓包", "キャプチャのエクスポート"),
    "There is nothing captured to export.": ("没有可导出的抓包内容。", "エクスポートできるキャプチャがありません。"),
    "The exported file can contain plaintext data, including passwords and other secrets. Only share it with people you trust.\n\nContinue?":
        ("导出的文件可能包含明文数据，包括密码等机密信息。请只分享给你信任的人。\n\n是否继续？",
         "エクスポートするファイルには、パスワードなどの機密情報を含む平文データが含まれる場合があります。信頼できる相手にのみ共有してください。\n\n続行しますか？"),
    "PCAPNG, for Wireshark (*.pcapng);;HAR, HTTP exchanges (*.har)":
        ("PCAPNG，供 Wireshark (*.pcapng);;HAR，HTTP 交互 (*.har)",
         "PCAPNG、Wireshark 用 (*.pcapng);;HAR、HTTP のやり取り (*.har)"),
    "Could not write the file:\n%1": ("无法写入文件：\n%1", "ファイルを書き込めませんでした：\n%1"),
    "Only the %1 selected connection(s) (otherwise all %2)":
        ("仅导出选中的 %1 条连接(否则导出全部 %2 条)", "選択した %1 件の接続のみ(それ以外は全 %2 件)"),
    "Decrypted HTTPS in Wireshark (PCAPNG):":
        ("解密的 HTTPS 在 Wireshark 中(PCAPNG)：", "復号した HTTPS の Wireshark 表示（PCAPNG）："),
    "Keep real ports (443); use Wireshark's \"Decode As\" to read it as HTTP":
        ("保留真实端口(443);在 Wireshark 用“Decode As”按 HTTP 读取",
         "実際のポート(443)を保持。Wireshark の「Decode As」で HTTP として読む"),
    "Use port 80 so Wireshark shows HTTP automatically":
        ("改用 80 端口,Wireshark 自动按 HTTP 显示", "ポート 80 を使い、Wireshark が自動で HTTP 表示"),
    "Keep real ports (443) and show HTTP automatically (Exported PDU; no TCP-stream view)":
        ("保留真实端口(443)且自动按 HTTP 显示(Exported PDU;无 TCP 流视图)",
         "実際のポート(443)を保持し自動で HTTP 表示（Exported PDU。TCP ストリーム表示なし）"),
    "Keep real ports (decrypted HTTPS stays on 443; use Wireshark's \"Decode As\" to read it as HTTP)":
        ("保留真实端口(解密的 HTTPS 仍为 443;在 Wireshark 用“Decode As”按 HTTP 解析)",
         "実際のポートを保持(復号した HTTPS は 443 のまま。Wireshark の「Decode As」で HTTP として解析)"),

    # ---- HTTPS decryption (MITM) ----
    "Decrypt HTTPS": ("解密 HTTPS", "HTTPS を復号"),
    "This computer": ("本机", "このコンピューター"),
    "Capture the connections of this computer's programs": ("抓取本机程序的连接", "このコンピューターのプログラムの接続をキャプチャします"),
    "Proxy gateway": ("代理网关", "プロキシゲートウェイ"),
    "Capture the connections other devices make through the proxy gateway": ("抓取其他设备通过代理网关建立的连接", "他の端末がプロキシゲートウェイ経由で行う接続をキャプチャします"),
    "Decrypt captured HTTPS (port 443) connections with WinRoute's root certificate. Capture must be started as well.":
        ("用 WinRoute 的根证书解密抓取到的 HTTPS(443 端口)连接。还需先开始抓包。",
         "WinRoute のルート証明書でキャプチャした HTTPS(ポート 443)接続を復号します。キャプチャも開始する必要があります。"),
    "Decrypt HTTPS:": ("解密 HTTPS：", "HTTPS を復号："),
    "The proxy gateway is not enabled": ("代理网关未启用", "プロキシゲートウェイが有効になっていません"),
    "Capture:": ("抓取：", "キャプチャ："),
    "Decrypt the HTTPS connections of this computer's programs. This computer must trust WinRoute's root certificate.":
        ("解密本机程序的 HTTPS 连接。本机需要信任 WinRoute 的根证书。",
         "このコンピューターのプログラムの HTTPS 接続を復号します。このコンピューターが WinRoute のルート証明書を信頼している必要があります。"),
    "Decrypt the HTTPS connections other devices make through the proxy gateway. Those devices must trust WinRoute's root certificate.":
        ("解密其他设备通过代理网关建立的 HTTPS 连接。这些设备需要信任 WinRoute 的根证书。",
         "他の端末がプロキシゲートウェイ経由で行う HTTPS 接続を復号します。それらの端末が WinRoute のルート証明書を信頼している必要があります。"),
    "To decrypt HTTPS through the proxy gateway, the devices using it must trust WinRoute's root certificate.\n\nCreate the root certificate now? You can then export it with \"Root Certificate...\" and install it on those devices.":
        ("要解密通过代理网关的 HTTPS，使用网关的设备需要信任 WinRoute 的根证书。\n\n现在创建根证书吗？之后可以用“根证书...”导出，并安装到这些设备上。",
         "プロキシゲートウェイ経由の HTTPS を復号するには、利用する端末が WinRoute のルート証明書を信頼している必要があります。\n\n今すぐルート証明書を作成しますか？その後「ルート証明書...」でエクスポートし、それらの端末にインストールできます。"),
    "%1 - %2 HTTPS decryption failed : %3": ("%1 - %2 HTTPS 解密失败：%3", "%1 - %2 HTTPS 復号に失敗：%3"),
    "Root Certificate...": ("根证书...", "ルート証明書..."),
    "Could not prepare the root certificate:\n%1": ("无法准备根证书：\n%1", "ルート証明書を準備できませんでした：\n%1"),
    "To decrypt HTTPS, this computer must trust WinRoute's root certificate. Without it, browsers will warn about every decrypted site.\n\nCreate and install the root certificate now?":
        ("要解密 HTTPS，本机必须信任 WinRoute 的根证书。否则浏览器会对每个被解密的站点发出警告。\n\n现在创建并安装根证书吗？",
         "HTTPS を復号するには、この PC が WinRoute のルート証明書を信頼する必要があります。信頼しないと、復号したサイトごとにブラウザーが警告します。\n\n今すぐルート証明書を作成してインストールしますか？"),
    "WinRoute's root certificate is not trusted by this computer, so browsers will warn about every decrypted site.\n\nInstall it now?":
        ("本机尚未信任 WinRoute 的根证书，浏览器会对每个被解密的站点发出警告。\n\n现在安装吗？",
         "この PC は WinRoute のルート証明書を信頼していないため、復号したサイトごとにブラウザーが警告します。\n\n今すぐインストールしますか？"),
    "Could not install the root certificate:\n%1": ("无法安装根证书：\n%1", "ルート証明書をインストールできませんでした：\n%1"),
    "\nCommon name: %1": ("\n通用名称：%1", "\nコモンネーム：%1"),
    "\nOrganization: %1": ("\n组织：%1", "\n組織：%1"),
    "\nValid: %1 to %2": ("\n有效期：%1 至 %2", "\n有効期間：%1 ～ %2"),
    "\nSHA-256: %1": ("\nSHA-256：%1", "\nSHA-256：%1"),
    "WinRoute Root Certificate": ("WinRoute 根证书", "WinRoute ルート証明書"),
    "WinRoute uses this certificate to sign the per-site certificates it presents when decrypting HTTPS. Installing it marks it trusted on this computer, which covers browsers that use the Windows certificate store (Chrome, Edge). Firefox has its own store: import the exported certificate there manually.":
        ("WinRoute 用此证书为解密 HTTPS 时出示的各站点证书签名。安装它会在本机标记为受信任，适用于使用 Windows 证书存储的浏览器(Chrome、Edge)。Firefox 有自己的证书存储：请将导出的证书手动导入其中。",
         "WinRoute は HTTPS 復号時に提示するサイトごとの証明書をこの証明書で署名します。インストールするとこの PC で信頼済みとして扱われ、Windows の証明書ストアを使うブラウザー(Chrome、Edge)に適用されます。Firefox は独自のストアを持つため、エクスポートした証明書を手動でインポートしてください。"),
    "Generate": ("生成", "生成"),
    "Generate...": ("生成...", "生成..."),
    "Regenerate...": ("重新生成...", "再生成..."),
    "Install": ("安装", "インストール"),
    "New Root Certificate": ("新建根证书", "新しいルート証明書"),
    "Common name:": ("通用名称:", "コモンネーム:"),
    "Organization:": ("组织:", "組織:"),
    "Valid for:": ("有效期:", "有効期間:"),
    " years": (" 年", " 年"),
    "This name identifies WinRoute's certificate in your browser and the Windows certificate store.":
        ("此名称用于在浏览器和 Windows 证书存储中标识 WinRoute 的证书。",
         "この名前は、ブラウザーや Windows の証明書ストアで WinRoute の証明書を識別するために使われます。"),
    "Regenerate Root Certificate": ("重新生成根证书", "ルート証明書を再生成"),
    "This replaces the current root certificate. You will need to install the new one, and anything that trusted the old certificate will stop trusting WinRoute until then.\n\nContinue?":
        ("这会替换当前的根证书。你需要安装新证书,在此之前信任旧证书的一切都将不再信任 WinRoute。\n\n是否继续？",
         "現在のルート証明書を置き換えます。新しい証明書をインストールする必要があり、それまでは古い証明書を信頼していたものは WinRoute を信頼しなくなります。\n\n続行しますか？"),
    "Status: %1": ("状态：%1", "状態：%1"),
    "not created yet": ("尚未创建", "未作成"),
    "created and trusted by this computer": ("已创建并被本机信任", "作成済み・この PC が信頼"),
    "created, but not trusted by this computer": ("已创建，但本机尚未信任", "作成済み・この PC は未信頼"),
    "\nValid until: %1": ("\n有效期至：%1", "\n有効期限：%1"),
    "\nLocation: %1": ("\n位置：%1", "\n場所：%1"),
    "Root Certificate": ("根证书", "ルート証明書"),
    "Could not create the certificate:\n%1": ("无法创建证书：\n%1", "証明書を作成できませんでした：\n%1"),
    "Could not install the certificate:\n%1": ("无法安装证书：\n%1", "証明書をインストールできませんでした：\n%1"),
    "Could not remove the certificate:\n%1": ("无法移除证书：\n%1", "証明書を削除できませんでした：\n%1"),
    "Export Root Certificate": ("导出根证书", "ルート証明書をエクスポート"),
    "Certificate (*.crt *.pem)": ("证书 (*.crt *.pem)", "証明書 (*.crt *.pem)"),
    "Could not export the certificate:\n%1": ("无法导出证书：\n%1", "証明書をエクスポートできませんでした：\n%1"),
    # Relay, HTTPS decryption path
    "HTTPS decryption is not available": ("HTTPS 解密不可用", "HTTPS の復号は利用できません"),
    "%1 - %2 HTTPS decryption: the client asks for %3": ("%1 - %2 HTTPS 解密：客户端请求的是 %3", "%1 - %2 HTTPS 復号：クライアントが求めているのは %3"),
    "could not create a certificate for %1": ("无法为 %1 创建证书", "%1 の証明書を作成できませんでした"),
    "unexpected data before the TLS handshake": ("TLS 握手前出现意外数据", "TLS ハンドシェイク前に想定外のデータがありました"),
    "the server's certificate was rejected: %1": ("服务器证书被拒绝：%1", "サーバーの証明書が拒否されました：%1"),

    "&Open WinRoute": ("打开 WinRoute(&O)", "WinRoute を開く(&O)"),
    "Profiles": ("配置文件", "プロファイル"),
    "WinRoute": ("WinRoute", "WinRoute"),
    "Network interception started (%1)": ("网络拦截已启动（%1）", "ネットワークの捕捉を開始しました（%1）"),
    "Ready": ("就绪", "準備完了"),
    "Cannot start network interception: ": ("无法启动网络拦截：", "ネットワークの捕捉を開始できません："),
    "Not running: ": ("未运行：", "停止中："),
    "WinRoute cannot start network interception:\n\n": ("WinRoute 无法启动网络拦截：\n\n", "WinRoute はネットワークの捕捉を開始できません：\n\n"),
    "WinRoute - %1": ("WinRoute - %1", "WinRoute - %1"),
    "Profile: ": ("配置文件：", "プロファイル："),
    "Driver: %1": ("驱动：%1", "ドライバー：%1"),
    "Driver: not installed": ("驱动：未安装", "ドライバー：未インストール"),
    "Demo": ("Demo", "Demo"),
    "Unlimited": ("无限制", "無制限"),
    "The network driver is running": ("网络驱动正在运行", "ネットワークドライバーは実行中です"),
    "The network driver is installed but not running": ("网络驱动已安装但未运行", "ネットワークドライバーはインストール済みですが実行されていません"),
    "Signed by %1 — click for details": ("签名者：%1 — 点击查看详情", "署名者：%1 — クリックで詳細"),
    "%1 signatures — click for details": ("%1 张签名 — 点击查看详情", "署名 %1 件 — クリックで詳細"),
    "Driver Signature": ("驱动签名", "ドライバーの署名"),
    "The installed driver is not signed, or its signature could not be read.":
        ("已安装的驱动没有签名，或无法读取其签名。", "インストールされているドライバーは署名されていないか、署名を読み取れませんでした。"),
    "Signing certificates of %1:": ("%1 的签名证书：", "%1 の署名証明書："),
    "Certificate %1": ("证书 %1", "証明書 %1"),
    "Subject:": ("主体：", "サブジェクト："),
    "Issued by: %1": ("颁发者：%1", "発行者：%1"),
    "Imported Proxifier profile ": ("已导入 Proxifier 配置文件 ", "Proxifier のプロファイルをインポートしました："),
    "Cannot load profile %1: %2": ("无法加载配置文件 %1：%2", "プロファイル %1 を読み込めません：%2"),
    "Profile %1 loaded": ("已加载配置文件 %1", "プロファイル %1 を読み込みました"),
    "Cannot save profile %1: %2": ("无法保存配置文件 %1：%2", "プロファイル %1 を保存できません：%2"),
    "No profiles defined": ("没有配置文件", "プロファイルがありません"),
    "Load this profile": ("加载此配置文件", "このプロファイルを読み込みます"),
    "Profile Name:\n\nHint: WinRoute automatically loads the most recently used profile on start.":
        ("配置文件名称：\n\n提示：WinRoute 启动时会自动加载最近使用的配置文件。", "プロファイル名：\n\nヒント：WinRoute は起動時に最後に使用したプロファイルを自動的に読み込みます。"),
    "The profile name is empty or contains characters not allowed in file names.":
        ("配置文件名称为空，或包含文件名中不允许的字符。", "プロファイル名が空か、ファイル名に使用できない文字が含まれています。"),
    "New Profile": ("新建配置文件", "新しいプロファイル"),
    "Profile %1 already exists. Overwrite it?": ("配置文件 %1 已存在。要覆盖吗？", "プロファイル %1 は既に存在します。上書きしますか？"),
    "New profile %1 created": ("已创建新配置文件 %1", "新しいプロファイル %1 を作成しました"),
    "Save Profile As": ("配置文件另存为", "名前を付けてプロファイルを保存"),
    "Profile saved as %1": ("配置文件已另存为 %1", "プロファイルを %1 として保存しました"),
    "Import Profile": ("导入配置文件", "プロファイルのインポート"),
    "Profile Files (*.yml *.yaml *.ppx);;WinRoute Profile (*.yml);;Proxifier Profile (*.ppx);;All Files (*.*)":
        ("配置文件 (*.yml *.yaml *.ppx);;WinRoute 配置文件 (*.yml);;Proxifier 配置文件 (*.ppx);;所有文件 (*.*)",
         "プロファイル (*.yml *.yaml *.ppx);;WinRoute プロファイル (*.yml);;Proxifier プロファイル (*.ppx);;すべてのファイル (*.*)"),
    "Cannot import %1:\n%2": ("无法导入 %1：\n%2", "%1 をインポートできません：\n%2"),
    "Profile %1 imported from %2": ("已从 %2 导入配置文件 %1", "プロファイル %1 を %2 からインポートしました"),
    "Export Profile": ("导出配置文件", "プロファイルのエクスポート"),
    "WinRoute Profile (*.yml);;Proxifier Profile (*.ppx)":
        ("WinRoute 配置文件 (*.yml);;Proxifier 配置文件 (*.ppx)", "WinRoute プロファイル (*.yml);;Proxifier プロファイル (*.ppx)"),
    "Profile exported to %1": ("配置文件已导出到 %1", "プロファイルを %1 にエクスポートしました"),
    "Fail status of all proxies was reset": ("已重置所有代理的失败状态", "すべてのプロキシの失敗状態をリセットしました"),
    "Chain %1": ("代理链 %1", "チェーン %1"),
    "Please add a proxy server first (Profile > Upstream Proxies).": ("请先添加代理服务器（配置文件 > 上游代理）。", "先にプロキシサーバーを追加してください（プロファイル > 上流プロキシ）。"),
    "About WinRoute": ("关于 WinRoute", "WinRoute について"),
    "Version %1": ("版本 %1", "バージョン %1"),
    "Routes the network connections of Windows applications through SOCKS and HTTPS proxy servers according to proxification rules.":
        ("按照代理规则，让 Windows 应用程序的网络连接通过 SOCKS 和 HTTPS 代理服务器。",
         "プロキシ化ルールに従って、Windows アプリケーションのネットワーク接続を SOCKS / HTTPS プロキシサーバー経由にします。"),
    "Source code: %1": ("源代码：%1", "ソースコード：%1"),
    "Homepage: %1": ("主页：%1", "ホームページ：%1"),
    "Interception: %1": ("拦截方式：%1", "捕捉方式：%1"),
    "End Process": ("结束进程", "プロセスの終了"),
    "End Process &Tree": ("结束进程树(&T)", "プロセスツリーの終了(&T)"),
    "End Process Tree": ("结束进程树", "プロセスツリーの終了"),
    "Close %1?": ("要关闭 %1 吗？", "%1 を閉じますか？"),
    "Close the following processes:": ("要关闭以下进程：", "次のプロセスを閉じます："),
    "Close the selected process and the processes it launched:": ("要关闭所选进程及其启动的进程：", "選択したプロセスと、それが起動したプロセスを閉じます："),
    "End Tree": ("结束进程树", "ツリーを終了"),
    "Terminate the selected connection's process and its child processes": ("结束所选连接的进程及其子进程", "選択した接続のプロセスとその子プロセスを終了します"),
    "Close the selected process(es) and their child processes?\n\n": ("要关闭所选进程及其子进程吗？\n\n", "選択したプロセスとその子プロセスを閉じますか？\n\n"),
    "End Process: asked %1 to close its windows": ("结束进程：已请求 %1 关闭窗口", "プロセスの終了：%1 にウィンドウを閉じるよう要求しました"),
    "End Process: %1 closed its windows and exited": ("结束进程：%1 已关闭窗口并退出", "プロセスの終了：%1 はウィンドウを閉じて終了しました"),
    "End Process: %1 has no window, terminating it": ("结束进程：%1 没有窗口，正在强制结束", "プロセスの終了：%1 にはウィンドウがないため、強制終了します"),
    "End Process: %1 did not exit within %2 seconds, terminating it": ("结束进程：%1 在 %2 秒内未退出，正在强制结束", "プロセスの終了：%1 は %2 秒以内に終了しなかったため、強制終了します"),
    "End Process: %1 terminated": ("结束进程：%1 已强制结束", "プロセスの終了：%1 を強制終了しました"),
    "End Process: %1 ended": ("结束进程：%1 已结束", "プロセスの終了：%1 を終了しました"),
    "End Process: cannot end %1: %2": ("结束进程：无法结束 %1：%2", "プロセスの終了：%1 を終了できません：%2"),
    "Close the following process(es)?\n\n": ("要关闭以下进程吗？\n\n", "次のプロセスを閉じますか？\n\n"),
    "Cannot terminate process %1: %2": ("无法结束进程 %1：%2", "プロセス %1 を終了できません：%2"),
    "Down %1, Up %2": ("下行 %1，上行 %2", "受信 %1、送信 %2"),
    "WinRoute - %1\n%2 active connections\nDown %3, Up %4": ("WinRoute - %1\n%2 个活动连接\n下行 %3，上行 %4", "WinRoute - %1\nアクティブな接続 %2 件\n受信 %3、送信 %4"),
    "Local DNS is available, host names are resolved locally": ("本地 DNS 可用，主机名在本地解析", "ローカル DNS を利用できます。ホスト名はローカルで解決されます"),
    "Local DNS is not available, host names are resolved through proxy": ("本地 DNS 不可用，主机名通过代理解析", "ローカル DNS を利用できません。ホスト名はプロキシ経由で解決されます"),
    "The network changed": ("网络已变化", "ネットワークが変更されました"),
    "Cannot change autostart: ": ("无法更改开机自动启动：", "自動起動を変更できません："),
    "Autostart enabled": ("已启用开机自动启动", "自動起動を有効にしました"),
    "Autostart disabled": ("已禁用开机自动启动", "自動起動を無効にしました"),

    # ---- name resolution ----
    "WinRoute DNS settings": ("WinRoute DNS 设置", "WinRoute の DNS 設定"),
    "Detect DNS settings automatically": ("自动检测 DNS 设置", "DNS 設定を自動的に検出する"),
    "Resolve hostnames through proxy": ("通过代理解析主机名", "プロキシ経由でホスト名を解決する"),
    "Resolve host names:": ("解析主机名：", "ホスト名の解決："),
    "Advanced Rule Settings": ("规则高级设置", "ルールの詳細設定"),
    "Network Interface": ("网卡", "ネットワークインターフェイス"),
    "How host names of this rule's connections are resolved. This overrides the profile's Name Resolution setting for this rule.":
        ("本规则的连接如何解析主机名。本规则的这项设置优先于配置文件的域名解析设置。",
         "このルールの接続でホスト名を解決する方法です。このルールでは、プロファイルの名前解決の設定より優先されます。"),
    "Host names: resolved through %1": ("主机名：通过 %1 解析", "ホスト名：%1 経由で解決"),
    "Host names: resolved through the rule's exit": ("主机名：通过规则的出口解析", "ホスト名：ルールの出口経由で解決"),
    "The rule's exit": ("规则的出口", "ルールの出口"),
    "The rule's exit (Direct: the resolver for direct connections in Name Resolution)": ("规则的出口（直连规则：按域名解析中的“直接连接的解析代理”）", "ルールの出口（直接接続：名前解決の「直接接続の解決に使うプロキシ」に従う）"),
    "Resolve through:": ("解析代理：", "解決に使うプロキシ："),
    "Resolver for direct connections:": ("直接连接的解析代理：", "直接接続の解決に使うプロキシ："),
    "Direct connections have no proxy of their own: their host names are resolved through the chosen proxy or chain.":
        ("直接连接没有自己的代理：其主机名通过所选的代理或代理链解析。",
         "直接接続には独自のプロキシがないため、ホスト名は選択したプロキシまたはチェーン経由で解決されます。"),
    "(no proxy servers)": ("（没有代理服务器）", "（プロキシサーバーがありません）"),
    "DNS": ("DNS", "DNS"),
    "Proxy Chains": ("代理链", "プロキシチェーン"),
    "Default DNS": ("设为默认 DNS", "既定の DNS に設定"),
    "Use this chain as the default DNS proxy: it resolves the host names of direct connections while names are resolved through a proxy (Name Resolution)":
        ("将此代理链用作默认 DNS 代理：通过代理解析主机名时，由它解析直接连接的主机名（域名解析）",
         "このチェーンを既定の DNS プロキシにします。プロキシ経由で名前を解決するとき、直接接続のホスト名を解決します（名前解決）"),
    "Use this proxy as the default DNS proxy: it resolves the host names of direct connections while names are resolved through a proxy (Name Resolution)":
        ("将此代理用作默认 DNS 代理：通过代理解析主机名时，由它解析直接连接的主机名（域名解析）",
         "このプロキシを既定の DNS プロキシにします。プロキシ経由で名前を解決するとき、直接接続のホスト名を解決します（名前解決）"),
    "The default DNS proxy: resolves the host names of direct connections while names are resolved through a proxy (Name Resolution)":
        ("默认 DNS 代理：通过代理解析主机名时，由它解析直接连接的主机名（域名解析）",
         "既定の DNS プロキシ：プロキシ経由で名前を解決するとき、直接接続のホスト名を解決します（名前解決）"),
    "Resolving through a proxy": ("通过代理解析", "プロキシ経由の解決"),
    "DNS server:": ("DNS 服务器：", "DNS サーバー："),
    "8.8.8.8": ("8.8.8.8", "8.8.8.8"),
    "Asked over TCP, through the chosen proxy or chain": ("经所选代理或代理链，以 TCP 查询", "選択したプロキシまたはチェーン経由で、TCP で問い合わせます"),
    "The DNS server must be an IP address, optionally with a port, for example 8.8.8.8 or 8.8.8.8:53.":
        ("DNS 服务器必须是 IP 地址，可附带端口，例如 8.8.8.8 或 8.8.8.8:53。",
         "DNS サーバーは IP アドレスで指定してください。ポートも指定できます（例：8.8.8.8、8.8.8.8:53）。"),
    "proxy %1": ("代理 %1", "プロキシ %1"),
    "chain %1": ("代理链 %1", "チェーン %1"),
    "proxy #%1": ("代理 #%1", "プロキシ #%1"),
    "invalid DNS server address %1": ("DNS 服务器地址 %1 无效", "DNS サーバーのアドレス %1 が無効です"),
    "%1 does not exist or has no enabled proxy servers": ("%1 不存在，或没有已启用的代理服务器", "%1 が存在しないか、有効なプロキシサーバーがありません"),
    "invalid DNS response": ("DNS 响应无效", "DNS 応答が無効です"),
    "no address in the DNS response": ("DNS 响应中没有地址", "DNS 応答にアドレスがありません"),
    "connection closed by the DNS server": ("DNS 服务器关闭了连接", "DNS サーバーが接続を閉じました"),
    "Could not resolve %1 through %2 - %3": ("无法通过 %2 解析 %1 - %3", "%2 経由で %1 を解決できません - %3"),
    "%1 - %2 resolved through %3 as %4": ("%1 - %2 通过 %3 解析为 %4", "%1 - %2 を %3 経由で %4 に解決しました"),
    "Host names: resolved on this computer": ("主机名：在本机解析", "ホスト名：このコンピューターで解決"),
    "As set in Name Resolution": ("跟随域名解析设置", "名前解決の設定に従う"),
    "Through a proxy": ("通过代理解析", "プロキシ経由で解決"),
    "On this computer": ("在本机解析", "このコンピューターで解決"),
    "Add target hosts to resolve this rule's names through a proxy or on this computer. Without them the rule follows the Name Resolution setting.":
        ("填写目标主机后，才能为本规则单独指定「通过代理解析」或「在本机解析」；未填写时本规则跟随域名解析设置。",
         "このルールの名前を「プロキシ経由で解決」または「このコンピューターで解決」にするには、接続先ホストを入力してください。未入力の場合、ルールは名前解決の設定に従います。"),
    "UDP": ("UDP", "UDP"),
    "TCP": ("TCP", "TCP"),
    "TCP/UDP": ("TCP/UDP", "TCP/UDP"),
    "%1 - UDP socket is not tunnelled, filtering disabled": ("%1 - 该 UDP 套接字不走代理，已停止过滤", "%1 - この UDP ソケットはトンネルされないため、フィルタリングを無効にしました"),
    "Try to resolve via local DNS service first\n(may cause significant delays if local DNS is unavailable!)":
        ("先尝试使用本地 DNS 服务解析\n（本地 DNS 不可用时可能导致明显延迟！）", "最初にローカル DNS サービスで解決を試みる\n（ローカル DNS が利用できない場合は大きな遅延が発生することがあります！）"),
    "Note": ("注意", "注意"),
    "It is impossible to get real IP addresses through proxy.\nWinRoute assigns \"fake\" IP addresses (198.18.*.*) that are only valid when it is running.":
        ("通过代理无法获得真实的 IP 地址。\nWinRoute 会分配“虚拟”IP 地址（198.18.*.*），它们只在 WinRoute 运行时有效。", "プロキシ経由では実際の IP アドレスを取得できません。\nWinRoute は「仮想」IP アドレス（198.18.*.*）を割り当てます。これは WinRoute の実行中のみ有効です。"),
    "DNS name list": ("域名列表", "DNS 名リスト"),
    "Do NOT resolve the following": ("不解析以下域名", "次の名前は解決しない"),
    "Resolve ONLY the following": ("只解析以下域名", "次の名前のみ解決する"),
    "Example:\nlocalhost; *.example.com; %ComputerName%; %SimpleHostnames%":
        ("示例：\nlocalhost; *.example.com; %ComputerName%; %SimpleHostnames%", "例：\nlocalhost; *.example.com; %ComputerName%; %SimpleHostnames%"),

    # ---- profile ----
    "Direct": ("直接连接", "直接接続"),
    "Block": ("阻止", "ブロック"),
    "Proxy %1 %2": ("代理 %1 %2", "プロキシ %1 %2"),
    "Proxy <missing>": ("代理 <不存在>", "プロキシ <見つかりません>"),
    "Chain <missing>": ("代理链 <不存在>", "チェーン <見つかりません>"),
    "Not a Proxifier/WinRoute profile": ("不是 Proxifier/WinRoute 配置文件", "Proxifier/WinRoute のプロファイルではありません"),
    "Not a WinRoute profile": ("不是 WinRoute 配置文件", "WinRoute のプロファイルではありません"),
    "YAML error: %1": ("YAML 错误：%1", "YAML エラー：%1"),
    "XML error at line %1: %2": ("第 %1 行 XML 错误：%2", "%1 行目の XML エラー：%2"),
    "Password of proxy %1 is encrypted in a format WinRoute cannot read; please re-enter it.":
        ("代理 %1 的密码采用了 WinRoute 无法读取的加密格式，请重新输入。", "プロキシ %1 のパスワードは WinRoute で読み取れない形式で暗号化されています。再入力してください。"),

    # ---- proxy server dialog ----
    "Advanced Proxy Server Settings": ("代理服务器高级设置", "プロキシサーバーの詳細設定"),
    "Appearance": ("外观", "表示"),
    "(\"address:port\" by default)": ("（默认为“地址:端口”）", "（既定は「アドレス:ポート」）"),
    "Custom Label:": ("自定义标签：", "カスタムラベル："),
    "Other": ("其他", "その他"),
    "Use target hostname in proxy request if available": ("代理请求中尽量使用目标主机名", "可能な場合はプロキシ要求に接続先のホスト名を使用する"),
    "Proxy Server": ("代理服务器", "プロキシサーバー"),
    "Server": ("服务器", "サーバー"),
    "IP address or host name": ("IP 地址或主机名", "IP アドレスまたはホスト名"),
    "SOCKS Version 4": ("SOCKS 版本 4", "SOCKS バージョン 4"),
    "SOCKS Version 5": ("SOCKS 版本 5", "SOCKS バージョン 5"),
    "HTTPS": ("HTTPS", "HTTPS"),
    "HTTP": ("HTTP", "HTTP"),
    "Address:": ("地址：", "アドレス："),
    "Port:": ("端口：", "ポート："),
    "Protocol:": ("协议：", "プロトコル："),
    "Authentication": ("身份验证", "認証"),
    "Enable": ("启用", "有効"),
    "Use NTLM": ("使用 NTLM", "NTLM を使用"),
    "Use Kerberos": ("使用 Kerberos", "Kerberos を使用"),
    "Not supported": ("不支持", "未対応"),
    "Username:": ("用户名：", "ユーザー名："),
    "Password:": ("密码：", "パスワード："),
    "Options": ("选项", "オプション"),
    "Use SOCKS 4A extension (remote hostname resolving feature)": ("使用 SOCKS 4A 扩展（远程解析主机名）", "SOCKS 4A 拡張を使用する（リモートでのホスト名解決）"),
    "OK": ("确定", "OK"),
    "Check": ("检测", "チェック"),
    "Advanced...": ("高级...", "詳細設定..."),
    "Cancel": ("取消", "キャンセル"),
    "No options for SOCKS5 are available.": ("SOCKS5 没有可用选项。", "SOCKS5 には設定できるオプションがありません。"),
    "The proxy must support HTTP tunneling (CONNECT requests).": ("代理必须支持 HTTP 隧道（CONNECT 请求）。", "プロキシは HTTP トンネリング（CONNECT 要求）に対応している必要があります。"),
    "HTTP proxy servers can be used for HTTP connections only.": ("HTTP 代理服务器只能用于 HTTP 连接。", "HTTP プロキシサーバーは HTTP 接続にのみ使用できます。"),
    "Please enter the proxy server address.": ("请输入代理服务器地址。", "プロキシサーバーのアドレスを入力してください。"),

    # ---- proxy checker ----
    "Chain": ("代理链", "チェーン"),
    "Proxy server:": ("代理服务器：", "プロキシサーバー："),
    "Target host:": ("目标主机：", "接続先ホスト："),
    "Start Testing": ("开始测试", "テスト開始"),
    "Close": ("关闭", "閉じる"),
    "<b>Testing Started...</b>": ("<b>开始测试...</b>", "<b>テストを開始しました...</b>"),
    "Proxy Server%1<br>&nbsp;&nbsp;Address: %2:%3<br>&nbsp;&nbsp;Protocol: %4<br>&nbsp;&nbsp;Authentication: %5":
        ("代理服务器%1<br>&nbsp;&nbsp;地址：%2:%3<br>&nbsp;&nbsp;协议：%4<br>&nbsp;&nbsp;身份验证：%5",
         "プロキシサーバー%1<br>&nbsp;&nbsp;アドレス：%2:%3<br>&nbsp;&nbsp;プロトコル：%4<br>&nbsp;&nbsp;認証：%5"),
    "YES": ("是", "あり"),
    "NO": ("否", "なし"),
    "<b>Connection Test</b>": ("<b>连接测试</b>", "<b>接続テスト</b>"),
    "Connecting to %1:%2 ...": ("正在连接 %1:%2 ...", "%1:%2 に接続しています..."),
    "Connection established %1 (%2 ms)": ("连接已建立 %1（%2 毫秒）", "接続しました %1（%2 ミリ秒）"),
    "<b>Connection through the Proxy Server Test</b>": ("<b>通过代理服务器连接测试</b>", "<b>プロキシサーバー経由の接続テスト</b>"),
    "Connecting to %1:%2 through the proxy ...": ("正在通过代理连接 %1:%2 ...", "プロキシ経由で %1:%2 に接続しています..."),
    "Connection to %1 established through the proxy %2 (%3 ms)": ("已通过代理连接到 %1 %2（%3 毫秒）", "プロキシ経由で %1 に接続しました %2（%3 ミリ秒）"),
    "<b>TLS Handshake Test</b>": ("<b>TLS 握手测试</b>", "<b>TLS ハンドシェイクテスト</b>"),
    "TLS handshake %1 (%2 ms)": ("TLS 握手 %1（%2 毫秒）", "TLS ハンドシェイク %1（%2 ミリ秒）"),
    "TLS warning: %1": ("TLS 警告：%1", "TLS 警告：%1"),
    "%1 : TLS handshake timed out": ("%1：TLS 握手超时", "%1：TLS ハンドシェイクがタイムアウトしました"),
    "TLS backend unavailable; skipping the HTTPS request test (the tunnel is up).":
        ("没有可用的 TLS 后端，跳过 HTTPS 请求测试（隧道已建立）。", "TLS バックエンドが利用できないため、HTTPS 要求テストをスキップします（トンネルは確立済み）。"),
    "<b>HTTP Request Test</b>": ("<b>HTTP 请求测试</b>", "<b>HTTP 要求テスト</b>"),
    "Response: %1 %2": ("响应：%1 %2", "応答：%1 %2"),
    "%1 : connection closed without a response": ("%1：连接已关闭，没有收到响应", "%1：応答がないまま接続が閉じられました"),
    "%1 : no response within 10 seconds": ("%1：10 秒内没有响应", "%1：10 秒以内に応答がありません"),
    "UDP test skipped: a proxy chain cannot be tested for UDP.":
        ("跳过 UDP 测试：代理链无法测试 UDP。", "UDP テストをスキップ：プロキシチェーンは UDP をテストできません。"),
    "UDP test skipped: UDP applies to SOCKS5 proxies only.":
        ("跳过 UDP 测试：UDP 仅适用于 SOCKS5 代理。", "UDP テストをスキップ：UDP は SOCKS5 プロキシにのみ適用されます。"),
    "<b>UDP Support Test (SOCKS5 UDP ASSOCIATE)</b>":
        ("<b>UDP 支持测试（SOCKS5 UDP ASSOCIATE）</b>", "<b>UDP 対応テスト（SOCKS5 UDP ASSOCIATE）</b>"),
    "Requesting a UDP relay from %1:%2 ...": ("正在向 %1:%2 请求 UDP 中继 ...", "%1:%2 に UDP リレーを要求しています ..."),
    "not a SOCKS5 proxy": ("不是 SOCKS5 代理", "SOCKS5 プロキシではありません"),
    "proxy requires authentication": ("代理需要身份验证", "プロキシは認証が必要です"),
    "unsupported authentication method": ("不支持的身份验证方法", "サポートされていない認証方式です"),
    "authentication failed": ("身份验证失败", "認証に失敗しました"),
    "malformed reply": ("回复格式错误", "応答の形式が不正です"),
    "UDP ASSOCIATE rejected (code %1)": ("UDP ASSOCIATE 被拒绝（代码 %1）", "UDP ASSOCIATE が拒否されました（コード %1）"),
    "Relay granted at %1:%2": ("已分配中继 %1:%2", "リレーが %1:%2 に割り当てられました"),
    "cannot open a local UDP socket": ("无法打开本地 UDP 套接字", "ローカル UDP ソケットを開けません"),
    "Sending a DNS query to 8.8.8.8:53 through the relay ...":
        ("正在通过中继向 8.8.8.8:53 发送 DNS 查询 ...", "リレー経由で 8.8.8.8:53 に DNS クエリを送信しています ..."),
    "no reply from the relay within 5 seconds (UDP may be blocked)":
        ("5 秒内没有收到中继的回复（UDP 可能被阻止）", "5 秒以内にリレーから応答がありません（UDP がブロックされている可能性があります）"),
    "the proxy did not grant a UDP relay in time": ("代理未能及时分配 UDP 中继", "プロキシが UDP リレーを時間内に割り当てませんでした"),
    "UDP ASSOCIATE: %1 supported (a DNS reply came back through the relay)":
        ("UDP ASSOCIATE：%1 支持（已通过中继收到 DNS 回复）", "UDP ASSOCIATE：%1 対応（リレー経由で DNS 応答を受信）"),
    "UDP ASSOCIATE: %1 not available%2": ("UDP ASSOCIATE：%1 不可用%2", "UDP ASSOCIATE：%1 利用不可%2"),
    "<b>UDP Reachability and NAT Test (STUN)</b>":
        ("<b>UDP 可达性与 NAT 测试（STUN）</b>", "<b>UDP 到達性・NAT テスト（STUN）</b>"),
    "UDP Reachability and NAT Test (STUN)":
        ("UDP 可达性与 NAT 测试（STUN）", "UDP 到達性・NAT テスト（STUN）"),
    "Resolving %1 ...": ("正在解析 %1 ...", "%1 を解決しています ..."),
    "Could not resolve %1%2": ("无法解析 %1%2", "%1 を解決できません%2"),
    "STUN test skipped: could not resolve any STUN server.":
        ("跳过 STUN 测试：无法解析任何 STUN 服务器。", "STUN テストをスキップ：STUN サーバーを解決できませんでした。"),
    "STUN test skipped: no STUN server selected.":
        ("跳过 STUN 测试：未选择 STUN 服务器。", "STUN テストをスキップ：STUN サーバーが選択されていません。"),
    "Custom:": ("自定义：", "カスタム："),
    "Extra STUN servers in addition to the ticked presets, as host:port, separated by ; or spaces.":
        ("在勾选的预置服务器之外额外添加的 STUN 服务器,格式为 host:port,用 ; 或空格分隔。",
         "チェックしたプリセットに加えて使う STUN サーバー。host:port 形式で、; またはスペースで区切ります。"),
    "Sending a STUN request to %1:%2 (%3) through the relay ...":
        ("正在通过中继向 %1:%2（%3）发送 STUN 请求 ...", "リレー経由で %1:%2（%3）に STUN リクエストを送信しています ..."),
    "%1 replied %2 - the exit is seen as %3:%4":
        ("%1 已回复 %2 —— 出口被看到为 %3:%4", "%1 が応答 %2 —— 出口は %3:%4 として見えています"),
    "%1 - no reply": ("%1 —— 无回包", "%1 —— 応答なし"),
    "UDP to an arbitrary host: %1 (0/%2 replied) - datagrams relayed, no reply. DNS may pass, but P2P/relay traffic (e.g. Steam) will not work.":
        ("到任意主机的 UDP：%1（0/%2 回复）—— 数据报已转发,无回包。DNS 可通,但 P2P/中继流量(如 Steam)无法工作。",
         "任意ホストへの UDP：%1（0/%2 応答）—— データグラムは転送、応答なし。DNS は通っても P2P/リレー通信（Steam など）は機能しません。"),
    "UDP to an arbitrary host: %1 (%2/%3 replied).":
        ("到任意主机的 UDP：%1（%2/%3 回复）。", "任意ホストへの UDP：%1（%2/%3 応答）。"),
    "NAT mapping: %1 - endpoint-independent (full-cone), %2:%3. P2P-capable.":
        ("NAT 映射:%1 —— 端点无关(full-cone),%2:%3。支持 P2P。",
         "NAT マッピング：%1 —— エンドポイント非依存（フルコーン）、%2:%3。P2P 対応。"),
    "NAT mapping: %1 - address/port-dependent (symmetric), %2:%3 vs %4:%5. P2P unsupported.":
        ("NAT 映射:%1 —— 地址/端口相关(对称型),%2:%3 ≠ %4:%5。不支持 P2P。",
         "NAT マッピング：%1 —— アドレス/ポート依存（対称型）、%2:%3 ≠ %4:%5。P2P 非対応。"),
    "NAT mapping: single reply; type undetermined.":
        ("NAT 映射:仅单台响应,无法判定类型。", "NAT マッピング：応答 1 件のみ、種類は判定不可。"),
    "<b>Testing Finished.</b> Proxy server is working correctly!": ("<b>测试完成。</b>代理服务器工作正常！", "<b>テスト完了。</b>プロキシサーバーは正常に動作しています！"),
    "<b>Testing Finished.</b> <span style='color:#c0201a'>The proxy server test failed.</span>":
        ("<b>测试完成。</b> <span style='color:#c0201a'>代理服务器测试失败。</span>", "<b>テスト完了。</b> <span style='color:#c0201a'>プロキシサーバーのテストに失敗しました。</span>"),

    # ---- proxy protocols ----
    "Could not connect to %1 - connection timeout": ("无法连接到 %1 - 连接超时", "%1 に接続できません - 接続タイムアウト"),
    "Could not connect to proxy %1 - connection timeout": ("无法连接到代理 %1 - 连接超时", "プロキシ %1 に接続できません - 接続タイムアウト"),
    "Could not connect through proxy %1 - proxy handshake timeout": ("无法通过代理 %1 连接 - 代理握手超时", "プロキシ %1 経由で接続できません - ハンドシェイクのタイムアウト"),
    "No target address": ("没有目标地址", "接続先アドレスがありません"),
    "No resolver available": ("没有可用的解析器", "利用できるリゾルバーがありません"),
    "Could not resolve %1 - %2": ("无法解析 %1 - %2", "%1 を解決できません - %2"),
    "Connection closed": ("连接已关闭", "接続が閉じられました"),
    "Connected to proxy %1": ("已连接到代理 %1", "プロキシ %1 に接続しました"),
    "Could not connect to %1 - %2": ("无法连接到 %1 - %2", "%1 に接続できません - %2"),
    "Could not connect to proxy %1 - %2": ("无法连接到代理 %1 - %2", "プロキシ %1 に接続できません - %2"),
    "Could not connect through proxy %1 - %2": ("无法通过代理 %1 连接 - %2", "プロキシ %1 経由で接続できません - %2"),
    "Connected to proxy %1 through the chain": ("已通过代理链连接到代理 %1", "チェーン経由でプロキシ %1 に接続しました"),
    "general SOCKS server failure": ("SOCKS 服务器一般性故障", "SOCKS サーバーの一般的な障害"),
    "connection not allowed by ruleset": ("规则集不允许此连接", "ルールセットにより接続が許可されていません"),
    "network unreachable": ("网络不可达", "ネットワークに到達できません"),
    "host unreachable": ("主机不可达", "ホストに到達できません"),
    "connection refused by the target": ("目标拒绝连接", "接続先が接続を拒否しました"),
    "TTL expired": ("TTL 已过期", "TTL の期限切れ"),
    "command not supported": ("不支持该命令", "コマンドはサポートされていません"),
    "address type not supported": ("不支持该地址类型", "アドレスの種類はサポートされていません"),
    "error code %1": ("错误代码 %1", "エラーコード %1"),
    "Could not connect through proxy %1 - not a SOCKS5 proxy": ("无法通过代理 %1 连接 - 不是 SOCKS5 代理", "プロキシ %1 経由で接続できません - SOCKS5 プロキシではありません"),
    "Could not connect through proxy %1 - proxy requires authentication": ("无法通过代理 %1 连接 - 代理需要身份验证", "プロキシ %1 経由で接続できません - プロキシは認証を必要としています"),
    "Could not connect through proxy %1 - unsupported authentication method %2": ("无法通过代理 %1 连接 - 不支持的身份验证方式 %2", "プロキシ %1 経由で接続できません - 未対応の認証方式 %2"),
    "Could not connect through proxy %1 - authentication failed (wrong username or password)":
        ("无法通过代理 %1 连接 - 身份验证失败（用户名或密码错误）", "プロキシ %1 経由で接続できません - 認証に失敗しました（ユーザー名またはパスワードが違います）"),
    "Could not connect through proxy %1 - malformed reply": ("无法通过代理 %1 连接 - 应答格式错误", "プロキシ %1 経由で接続できません - 不正な応答"),
    "Could not connect through proxy %1 - SOCKS4 does not support IPv6 targets": ("无法通过代理 %1 连接 - SOCKS4 不支持 IPv6 目标", "プロキシ %1 経由で接続できません - SOCKS4 は IPv6 の接続先に対応していません"),
    "identd authentication failed": ("identd 身份验证失败", "identd 認証に失敗しました"),
    "request rejected or failed": ("请求被拒绝或失败", "要求が拒否されたか失敗しました"),
    "Could not connect through proxy %1 - %2 (code %3)": ("无法通过代理 %1 连接 - %2（代码 %3）", "プロキシ %1 経由で接続できません - %2（コード %3）"),
    "Could not connect through proxy %1 - response header too large": ("无法通过代理 %1 连接 - 响应头过大", "プロキシ %1 経由で接続できません - 応答ヘッダーが大きすぎます"),
    "proxy requires authentication (HTTP 407)": ("代理需要身份验证（HTTP 407）", "プロキシは認証を必要としています（HTTP 407）"),
    "not an HTTP proxy": ("不是 HTTP 代理", "HTTP プロキシではありません"),
    "proxy returned HTTP %1": ("代理返回 HTTP %1", "プロキシが HTTP %1 を返しました"),

    # ---- proxy servers dialog ----
    "Address": ("地址", "アドレス"),
    "Port": ("端口", "ポート"),
    "Type": ("类型", "種類"),
    "Add...": ("添加...", "追加..."),
    "Edit...": ("编辑...", "編集..."),
    "Remove": ("删除", "削除"),
    "Check...": ("检测...", "チェック..."),
    "You can chain several proxy servers together:": ("可以将多个代理服务器串成代理链：", "複数のプロキシサーバーをチェーンとしてつなげられます："),
    "Proxy Chains...": ("代理链...", "プロキシチェーン..."),
    "Create": ("创建", "作成"),
    "Type...": ("类型...", "種類..."),
    "Drag and Drop proxy servers within a chain to alter the order.\nUse check boxes to enable/disable a proxy in a chain.":
        ("在代理链内拖放代理服务器可以调整顺序。\n用复选框启用/禁用链中的代理。", "チェーン内でプロキシサーバーをドラッグ＆ドロップすると順序を変更できます。\nチェックボックスでチェーン内のプロキシを有効/無効にします。"),
    "Proxy Chain": ("代理链", "プロキシチェーン"),
    "Chain name:": ("代理链名称：", "チェーン名："),
    "Drag and Drop a proxy server from the list to add it into a chain.": ("从列表中把代理服务器拖放到代理链中即可添加。", "リストからプロキシサーバーをドラッグ＆ドロップしてチェーンに追加します。"),
    " (Redundancy)": ("（冗余）", "（冗長化）"),
    " (Load Balancing)": ("（负载均衡）", "（負荷分散）"),
    "<missing proxy %1>": ("<不存在的代理 %1>", "<見つからないプロキシ %1>"),
    "Do you want to use this proxy by default?\n\nThe Default rule will be changed to use %1.\nYou can change this later in Proxification Rules.":
        ("要默认使用此代理吗？\n\nDefault 规则将改为使用 %1。\n之后可以在“代理规则”中修改。", "このプロキシを既定で使用しますか？\n\nDefault ルールが %1 を使用するように変更されます。\n後で「プロキシ化ルール」で変更できます。"),
    "Proxy Removal": ("删除代理", "プロキシの削除"),
    "Chain Removal": ("删除代理链", "チェーンの削除"),
    "%1 %2 is assigned as the Action for the following Rule(s):": ("%1 %2 被以下规则用作操作：", "%1 %2 は次のルールのアクションとして使用されています："),
    "Proxy": ("代理", "プロキシ"),
    "To proceed with the removal you can:": ("要继续删除，可以：", "削除を続行するには、次のいずれかを選択します："),
    "Remove the Rule(s)": ("删除这些规则", "ルールを削除する"),
    "Select a new Action:": ("选择新的操作：", "新しいアクションを選択："),
    "The Default rule is used when no other rule matches, so it cannot be removed.": ("Default 规则在其他规则都不匹配时使用，因此不能删除。", "Default ルールは他のルールに一致しない場合に使用されるため、削除できません。"),
    "Chain%1": ("代理链%1", "チェーン%1"),

    # ---- relay ----
    "%1 bytes": ("%1 字节", "%1 バイト"),
    "%1 bytes (%2)": ("%1 字节（%2）", "%1 バイト（%2）"),
    "no active profile": ("没有活动的配置文件", "有効なプロファイルがありません"),
    "proxy server #%1 used by rule %2 does not exist": ("规则 %2 使用的代理服务器 #%1 不存在", "ルール %2 で使用しているプロキシサーバー #%1 は存在しません"),
    "proxy chain #%1 used by rule %2 does not exist": ("规则 %2 使用的代理链 #%1 不存在", "ルール %2 で使用しているプロキシチェーン #%1 は存在しません"),
    "proxy chain %1 has no enabled proxy servers": ("代理链 %1 中没有启用的代理服务器", "プロキシチェーン %1 に有効なプロキシサーバーがありません"),
    "%1 - %2 matching %3 rule : using %4": ("%1 - %2 匹配规则 %3：使用 %4", "%1 - %2 ルール %3 に一致：%4 を使用"),
    "direct connection": ("直接连接", "直接接続"),
    "%1 - %2 %3, trying the next proxy in the chain": ("%1 - %2 %3，尝试链中的下一个代理", "%1 - %2 %3、チェーン内の次のプロキシを試します"),
    "%1 - %2 open directly": ("%1 - %2 直接连接", "%1 - %2 直接接続を開始"),
    "%1 - %2 open through proxy %3:%4 %5": ("%1 - %2 通过代理 %3:%4 %5 连接", "%1 - %2 プロキシ %3:%4 %5 経由で接続"),
    "%1 - %2 open through %3": ("%1 - %2 通过 %3 连接", "%1 - %2 %3 経由で接続"),
    "%1 - %2 error : %3": ("%1 - %2 错误：%3", "%1 - %2 エラー：%3"),
    "%1 - %2 close, %3 sent, %4 received, lifetime %5": ("%1 - %2 关闭，发送 %3，接收 %4，持续 %5", "%1 - %2 切断、送信 %3、受信 %4、接続時間 %5"),
    "%1 - %2 closed by the application before the connection was established": ("%1 - %2 在连接建立前被应用程序关闭", "%1 - %2 接続の確立前にアプリケーションが閉じました"),
    "Cannot bind the DNS resolver socket": ("无法绑定 DNS 解析器套接字", "DNS リゾルバーのソケットをバインドできません"),
    "Cannot start the local relay: ": ("无法启动本地中继：", "ローカルリレーを開始できません："),
    "IPv6 relay is not available: ": ("IPv6 中继不可用：", "IPv6 リレーを利用できません："),
    "Relay: unexpected connection from %1 dropped": ("中继：已丢弃来自 %1 的意外连接", "リレー：%1 からの想定外の接続を破棄しました"),

    # ---- rules ----
    "Proxification Rule": ("代理规则", "プロキシ化ルール"),
    "Enabled": ("启用", "有効"),
    "Name:": ("名称：", "名前："),
    "Applications": ("应用程序", "アプリケーション"),
    "Any": ("任意", "すべて"),
    "Browse...": ("浏览...", "参照..."),
    "Add Files...": ("添加文件...", "ファイルを追加..."),
    "Add Folder...": ("添加文件夹...", "フォルダーを追加..."),
    "Select a Folder": ("选择文件夹", "フォルダーの選択"),
    "Example: iexplore.exe; \"C:\\some app.exe\"; C:\\Games\\; fire*.exe": ("示例：iexplore.exe; \"C:\\some app.exe\"; C:\\Games\\; fire*.exe", "例：iexplore.exe; \"C:\\some app.exe\"; C:\\Games\\; fire*.exe"),
    "Target hosts": ("目标主机", "接続先ホスト"),
    "Example: 127.0.0.1; *.example.com; 192.168.1.*; 10.1.0.0-10.5.255.255": ("示例：127.0.0.1; *.example.com; 192.168.1.*; 10.1.0.0-10.5.255.255", "例：127.0.0.1; *.example.com; 192.168.1.*; 10.1.0.0-10.5.255.255"),
    "Target ports": ("目标端口", "接続先ポート"),
    "Example: 80; 8000-9000; 3128": ("示例：80; 8000-9000; 3128", "例：80; 8000-9000; 3128"),
    "Protocol:": ("协议：", "プロトコル："),
    "Per-rule network interface selection is not supported yet": ("暂不支持为规则指定网络接口", "ルールごとのネットワークインターフェイスの指定にはまだ対応していません"),
    "Action:": ("操作：", "アクション："),
    "Select Applications": ("选择应用程序", "アプリケーションの選択"),
    "Applications (*.exe);;All files (*.*)": ("应用程序 (*.exe);;所有文件 (*.*)", "アプリケーション (*.exe);;すべてのファイル (*.*)"),
    "Please enter the rule name.": ("请输入规则名称。", "ルール名を入力してください。"),
    "Target ports must look like: 80; 8000-9000; 3128": ("目标端口的格式应为：80; 8000-9000; 3128", "接続先ポートは次の形式で入力してください：80; 8000-9000; 3128"),
    "Name": ("名称", "名前"),
    "Target Hosts": ("目标主机", "接続先ホスト"),
    "Target Ports": ("目标端口", "接続先ポート"),
    "Action": ("操作", "アクション"),
    "Move up": ("上移", "上へ移動"),
    "Move down": ("下移", "下へ移動"),
    "Clone": ("复制", "複製"),
    "Rules are processed from top to bottom. Use the arrows at the right to change the order.\n\nUse check boxes to enable/disable a rule.":
        ("规则按从上到下的顺序处理。用右侧的箭头调整顺序。\n\n用复选框启用/禁用规则。", "ルールは上から順に処理されます。右側の矢印で順序を変更できます。\n\nチェックボックスでルールを有効/無効にします。"),
    "New": ("新规则", "新規"),
    " (copy)": ("（副本）", "（コピー）"),
    "The Default rule is used when all other rules do not match the connection parameters, so it cannot be removed.":
        ("Default 规则在所有其他规则都不匹配连接参数时使用，因此不能删除。", "Default ルールは他のすべてのルールが接続に一致しない場合に使用されるため、削除できません。"),

    # ---- statistics / traffic ----
    "Application / Target": ("应用程序 / 目标", "アプリケーション / 接続先"),
    "Active": ("活动", "アクティブ"),
    "Last Activity": ("最近活动", "最終アクティビティ"),
    "&Reset Statistics": ("重置统计(&R)", "統計のリセット(&R)"),
    "-%1 min": ("-%1 分钟", "-%1 分"),
    "Show Both": ("显示全部", "両方を表示"),
    "Incoming Only": ("仅接收", "受信のみ"),
    "Outgoing Only": ("仅发送", "送信のみ"),
    "Select the kind of the traffic to display": ("选择要显示的流量类型", "表示するトラフィックの種類を選択します"),
    "Clear": ("清除", "クリア"),
    "Incoming: %1 (max %2)": ("接收：%1（最大 %2）", "受信：%1（最大 %2）"),
    "Outgoing: %1 (max %2)": ("发送：%1（最大 %2）", "送信：%1（最大 %2）"),
    "Total: %1 received, %2 sent": ("合计：接收 %1，发送 %2", "合計：受信 %1、送信 %2"),
    "%1 B/sec": ("%1 B/秒", "%1 B/秒"),
    "%1 KB/sec": ("%1 KB/秒", "%1 KB/秒"),
    "%1 MB/sec": ("%1 MB/秒", "%1 MB/秒"),

    # ---- UDP over SOCKS5 ----
    "%1 (UDP)": ("%1 (UDP)", "%1 (UDP)"),
    "Route &UDP through SOCKS5": ("通过 SOCKS5 转发 UDP(&U)", "UDP を SOCKS5 で転送(&U)"),
    "Tunnel UDP through the proxy when a rule selects a SOCKS5 proxy (otherwise UDP goes directly)":
        ("当规则命中 SOCKS5 代理时，通过代理转发 UDP（否则 UDP 直接连接）",
         "ルールが SOCKS5 プロキシを選択したとき、UDP をプロキシ経由で転送します（それ以外は UDP は直接接続）"),
    "Log &DNS Activity": ("在日志中显示 DNS(&D)", "DNS をログに表示(&D)"),
    "Log DNS queries and replies: the server, the name asked, the answer, the program and whether it is resolved through the proxy":
        ("在日志中记录 DNS 的查询和应答：服务器、查询的域名、应答、发起程序，以及是否经过代理解析",
         "DNS のクエリと応答をログに記録します：サーバー、問い合わせたドメイン名、応答、発信元プログラム、プロキシ経由で解決するかどうか"),
    "DNS: %1 asked %2 for %3 (A), via proxy as %4":
        ("DNS：%1 向 %2 查询 %3（A），经代理解析为 %4", "DNS：%1 が %2 に %3（A）を問い合わせ、プロキシ経由で %4 に解決"),
    "DNS: %1 asked %2 for %3 (%4), via proxy, no record":
        ("DNS：%1 向 %2 查询 %3（%4），经代理解析，无记录", "DNS：%1 が %2 に %3（%4）を問い合わせ、プロキシ経由で解決、レコードなし"),
    "DNS: %1 asked %2 for %3 (%4), direct":
        ("DNS：%1 向 %2 查询 %3（%4），直连", "DNS：%1 が %2 に %3（%4）を問い合わせ、直接"),
    "DNS: %2 answered %1: %3 = %4":
        ("DNS：%2 应答 %1：%3 = %4", "DNS：%2 が %1 に応答：%3 = %4"),
    "(no records)": ("无记录", "レコードなし"),
    "unknown": ("未知", "不明"),
    "The driver service could not be stopped": ("无法停止驱动服务", "ドライバーサービスを停止できませんでした"),
    "The WinDivert service could not be stopped": ("无法停止 WinDivert 服务", "WinDivert サービスを停止できませんでした"),
    "Cannot update UDP filtering: %1": ("无法更新 UDP 过滤：%1", "UDP フィルタリングを更新できません：%1"),
    "%1 - %2 matching %3 rule : blocked (UDP)": ("%1 - %2 匹配规则 %3：已阻止（UDP）", "%1 - %2 がルール %3 に一致：ブロック（UDP）"),
    "%1 - %2 matching %3 rule : %4 does not support UDP, sending directly":
        ("%1 - %2 匹配规则 %3：%4 不支持 UDP，直接连接", "%1 - %2 がルール %3 に一致：%4 は UDP に対応していないため直接接続します"),
    "%1 - %2 matching %3 rule : proxy chains do not support UDP, sending directly":
        ("%1 - %2 匹配规则 %3：代理链不支持 UDP，直接连接", "%1 - %2 がルール %3 に一致：プロキシチェーンは UDP に対応していないため直接接続します"),
    "%1 - UDP proxy #%2 used by rule %3 does not exist":
        ("%1 - 规则 %3 使用的 UDP 代理 #%2 不存在", "%1 - ルール %3 が使用する UDP プロキシ #%2 は存在しません"),
    "Cannot delete %1: the driver is still loaded (close WinRoute, or restart Windows)":
        ("无法删除 %1：驱动仍在内核中（请关闭 WinRoute，或重启 Windows）", "%1 を削除できません：ドライバーがまだ読み込まれています（WinRoute を終了するか、Windows を再起動してください）"),
    "the network driver API is unavailable": ("网络驱动接口不可用", "ネットワークドライバー API を利用できません"),
    "no resolver available": ("解析器不可用", "リゾルバーを利用できません"),
    "could not resolve proxy %1 - %2": ("无法解析代理 %1 - %2", "プロキシ %1 を解決できませんでした - %2"),
    "not a SOCKS5 proxy": ("不是 SOCKS5 代理", "SOCKS5 プロキシではありません"),
    "SOCKS5 authentication method not accepted": ("SOCKS5 认证方式未被接受", "SOCKS5 認証方式が受け入れられませんでした"),
    "SOCKS5 authentication failed": ("SOCKS5 认证失败", "SOCKS5 認証に失敗しました"),
    "malformed SOCKS5 reply": ("SOCKS5 应答格式错误", "SOCKS5 応答の形式が不正です"),
    "the proxy does not support UDP (SOCKS5 reply %1)": ("代理不支持 UDP（SOCKS5 应答 %1）", "プロキシは UDP に対応していません（SOCKS5 応答 %1）"),
    "cannot open the local UDP socket": ("无法打开本地 UDP 套接字", "ローカル UDP ソケットを開けません"),
    "the proxy closed the control connection": ("代理关闭了控制连接", "プロキシが制御接続を閉じました"),
    "%1 - %2 open through proxy %3:%4 SOCKS5 (UDP)": ("%1 - %2 通过代理 %3:%4 SOCKS5 连接（UDP）", "%1 - %2 をプロキシ %3:%4 SOCKS5 経由で接続（UDP）"),
    "%1 - %2 UDP cannot use the proxy (%3); sending directly":
        ("%1 - %2 UDP 无法使用代理（%3），改为直接连接", "%1 - %2 UDP はプロキシを使用できません（%3）。直接接続します"),
    "%1 - %2 UDP closed, %3 sent, %4 received": ("%1 - %2 UDP 关闭，发送 %3，接收 %4", "%1 - %2 UDP 切断、送信 %3、受信 %4"),

    # ---- network driver ----
    "NetFilter SDK demo driver": ("NetFilter SDK 演示驱动", "NetFilter SDK デモドライバー"),
    "Driver %1": ("驱动 %1", "ドライバー %1"),
    "Unrecognized driver": ("无法识别的驱动", "認識できないドライバー"),
    "Unknown": ("未知", "不明"),
    "&Network Driver...": ("网络驱动(&N)...", "ネットワークドライバー(&N)..."),
    "Install, switch or uninstall the network driver": ("安装、切换或卸载网络驱动", "ネットワークドライバーのインストール・切り替え・アンインストール"),
    "Network Driver": ("网络驱动", "ネットワークドライバー"),
    "WinRoute captures connections with a NetFilter SDK driver. Choose which driver to use, or uninstall it.":
        ("WinRoute 通过 NetFilter SDK 驱动拦截网络连接。请选择要使用的驱动，或卸载它。",
         "WinRoute は NetFilter SDK のドライバーで接続を捕捉します。使用するドライバーを選択するか、アンインストールしてください。"),
    "Driver:": ("驱动：", "ドライバー："),
    "Use This Driver": ("使用此驱动", "このドライバーを使用"),
    "Uninstall Driver": ("卸载驱动", "ドライバーをアンインストール"),
    "an unrecognized driver": ("无法识别的驱动", "認識できないドライバー"),
    "Installed: %1 (running)": ("已安装：%1（运行中）", "インストール済み：%1（実行中）"),
    "Installed: %1 (stopped)": ("已安装：%1（已停止）", "インストール済み：%1（停止中）"),
    "No driver is installed.": ("未安装驱动。", "ドライバーがインストールされていません。"),
    "The evaluation driver from the NetFilter SDK. It stops capturing connections after a limited number of them, until Windows restarts.":
        ("NetFilter SDK 自带的评估版驱动。拦截的连接数达到上限后会停止工作，重启 Windows 后恢复。",
         "NetFilter SDK に付属する評価版ドライバーです。捕捉した接続数が上限に達すると、Windows を再起動するまで動作しません。"),
    "A release build of the driver, without a connection limit.": ("正式版驱动，没有连接数限制。", "製品版ドライバーで、接続数の制限はありません。"),
    "Switch to This Driver": ("切换到此驱动", "このドライバーに切り替え"),
    "Install This Driver": ("安装此驱动", "このドライバーをインストール"),
    "Network driver switched to %1": ("网络驱动已切换到 %1", "ネットワークドライバーを %1 に切り替えました"),
    "Could not switch the network driver: %1": ("无法切换网络驱动：%1", "ネットワークドライバーを切り替えできませんでした：%1"),
    "Could not switch to %1:\n%2": ("无法切换到 %1：\n%2", "%1 に切り替えできませんでした：\n%2"),
    "Uninstall the network driver? WinRoute cannot capture connections without it.":
        ("卸载网络驱动？没有它 WinRoute 无法拦截连接。", "ネットワークドライバーをアンインストールしますか？これがないと WinRoute は接続を捕捉できません。"),
    "Network driver uninstalled": ("网络驱动已卸载", "ネットワークドライバーをアンインストールしました"),
    "Could not uninstall the network driver: %1": ("无法卸载网络驱动：%1", "ネットワークドライバーをアンインストールできませんでした：%1"),
    "Could not uninstall the driver:\n%1": ("无法卸载驱动：\n%1", "ドライバーをアンインストールできませんでした：\n%1"),

    # ---- capture backends (NetFilter / WinDivert) ----
    "WinRoute can capture connections with the NetFilter SDK driver or with WinDivert. Choose a backend; for NetFilter, choose which driver to use.":
        ("WinRoute 可以用 NetFilter SDK 驱动或 WinDivert 拦截连接。请选择后端；选 NetFilter 时再选择使用哪个驱动。",
         "WinRoute は NetFilter SDK ドライバーまたは WinDivert で接続を捕捉できます。バックエンドを選び、NetFilter の場合は使用するドライバーも選択してください。"),
    "NetFilter SDK driver": ("NetFilter SDK 驱动", "NetFilter SDK ドライバー"),
    "WinDivert": ("WinDivert", "WinDivert"),
    "WinDivert (not available)": ("WinDivert（不可用）", "WinDivert（利用不可）"),
    "Backend:": ("后端：", "バックエンド："),
    "No NetFilter driver is installed.": ("未安装 NetFilter 驱动。", "NetFilter ドライバーがインストールされていません。"),
    "WinDivert.dll or its driver is missing next to WinRoute.exe, so this backend cannot be used.":
        ("WinRoute.exe 旁缺少 WinDivert.dll 或其驱动，无法使用此后端。",
         "WinRoute.exe の隣に WinDivert.dll またはそのドライバーがないため、このバックエンドは使用できません。"),
    "WinDivert captures TCP and UDP at the packet level. Host names come from observed DNS responses, or from WinRoute's fake DNS when \"Resolve hostnames through proxy\" is on.":
        ("WinDivert 在数据包层面拦截 TCP 和 UDP。主机名来自嗅探到的 DNS 应答；开启“通过代理解析主机名”后则来自 WinRoute 的假 DNS。",
         "WinDivert はパケットレベルで TCP と UDP を捕捉します。ホスト名は観測した DNS 応答から取得し、「プロキシ経由でホスト名を解決」が有効な場合は WinRoute の偽 DNS から取得します。"),
    "running": ("运行中", "実行中"),
    "not loaded": ("未加载", "未読み込み"),
    "WinDivert: %1": ("WinDivert：%1", "WinDivert：%1"),
    "Uninstall WinDivert": ("卸载 WinDivert", "WinDivert をアンインストール"),
    "Use WinDivert": ("使用 WinDivert", "WinDivert を使用"),
    "Capture backend switched to WinDivert": ("拦截后端已切换到 WinDivert", "捕捉バックエンドを WinDivert に切り替えました"),
    "Could not switch the capture backend: %1": ("无法切换拦截后端：%1", "捕捉バックエンドを切り替えできませんでした：%1"),
    "Could not apply the change:\n%1": ("无法应用更改：\n%1", "変更を適用できませんでした：\n%1"),
    "Uninstall the NetFilter driver? WinRoute cannot capture connections with this backend without it.":
        ("卸载 NetFilter 驱动？没有它，此后端无法拦截连接。",
         "NetFilter ドライバーをアンインストールしますか？これがないと、このバックエンドでは接続を捕捉できません。"),
    "Uninstall the WinDivert driver service?": ("卸载 WinDivert 驱动服务？", "WinDivert ドライバーサービスをアンインストールしますか？"),
    "WinDivert service uninstalled": ("WinDivert 服务已卸载", "WinDivert サービスをアンインストールしました"),
    "Could not uninstall:\n%1": ("无法卸载：\n%1", "アンインストールできませんでした：\n%1"),
    "Backend: %1": ("后端：%1", "バックエンド：%1"),
    "Backend: WinDivert (unavailable)": ("后端：WinDivert（不可用）", "バックエンド：WinDivert（利用不可）"),
    "WinDivert is capturing connections": ("WinDivert 正在拦截连接", "WinDivert が接続を捕捉しています"),
    "WinDivert is not loaded": ("WinDivert 未加载", "WinDivert は読み込まれていません"),
    "The driver is not signed, or its signature could not be read.":
        ("驱动未签名，或无法读取其签名。", "ドライバーは署名されていないか、署名を読み取れませんでした。"),
    "WinDivert is not available (WinDivert.dll or its driver is missing).":
        ("WinDivert 不可用（缺少 WinDivert.dll 或其驱动）。", "WinDivert は利用できません（WinDivert.dll またはそのドライバーがありません）。"),
    "WinDivert.dll could not be loaded; is it next to WinRoute.exe?":
        ("无法加载 WinDivert.dll；它是否在 WinRoute.exe 旁边？", "WinDivert.dll を読み込めませんでした。WinRoute.exe の隣にありますか？"),
    "WinDivert could not open the network layer (error %1). Administrator rights are required.":
        ("WinDivert 无法打开网络层（错误 %1）。需要管理员权限。",
         "WinDivert はネットワーク層を開けませんでした（エラー %1）。管理者権限が必要です。"),
    "Cannot open the WinDivert service (error %1)": ("无法打开 WinDivert 服务（错误 %1）", "WinDivert サービスを開けません（エラー %1）"),
    "Cannot delete the WinDivert service (error %1)": ("无法删除 WinDivert 服务（错误 %1）", "WinDivert サービスを削除できません（エラー %1）"),

    # ---- updates ----
    "Check for &Updates...": ("检查更新(&U)...", "更新の確認(&U)..."),
    "Check for Updates via &Proxy...": ("通过代理检查更新(&P)...", "プロキシ経由で更新を確認(&P)..."),
    "Check for and download updates through one of this profile's proxies":
        ("通过本配置中的某条代理检查并下载更新",
         "この設定のいずれかのプロキシ経由で更新を確認・ダウンロードします"),
    "Check for Updates": ("检查更新", "更新の確認"),
    "Check for and download updates through:":
        ("检查并下载更新时使用：", "更新の確認とダウンロードに使用する接続："),
    "Automatic U&pdates": ("自动更新(&P)", "自動更新(&P)"),
    "Check Through a Pro&xy": ("通过代理检查(&X)", "プロキシ経由で確認(&X)"),
    "Route automatic update checks and downloads through a proxy instead of connecting directly.":
        ("自动更新的检查和下载通过代理进行，而不是直接连接。",
         "自動更新の確認とダウンロードを、直接接続ではなくプロキシ経由で行います。"),
    "Install All Updates Automatically": ("自动安装所有更新", "すべての更新を自動でインストール"),
    "Install Required Updates Automatically": ("自动安装必须的更新", "必須の更新を自動でインストール"),
    "Ask Before Updating": ("更新前询问", "更新前に確認"),
    "Never Check": ("从不检查", "確認しない"),
    "Send Anonymous Usage &Statistics": ("发送匿名使用统计(&S)", "匿名の使用統計を送信(&S)"),
    "Send anonymous usage statistics to help improve WinRoute (no personal data).":
        ("发送匿名使用统计以帮助改进 WinRoute（不含个人信息）。",
         "WinRoute の改善に役立てるため、匿名の使用統計を送信します（個人情報は含みません）。"),
    "WinRoute Update": ("WinRoute 更新", "WinRoute の更新"),
    "Could not check for updates:\n%1": ("无法检查更新：\n%1", "更新を確認できませんでした：\n%1"),
    "WinRoute %1 is the latest version.": ("WinRoute %1 已是最新版本。", "WinRoute %1 は最新バージョンです。"),
    "WinRoute %1 is available; you have %2.\nUpdate now? WinRoute restarts when it is done.":
        ("WinRoute %1 已发布，当前版本是 %2。\n现在更新吗？更新完成后 WinRoute 会重新启动。",
         "WinRoute %1 が利用できます（現在のバージョンは %2）。\n今すぐ更新しますか？完了後に WinRoute が再起動します。"),
    "Update": ("更新", "更新"),
    "Later": ("以后再说", "後で"),
    "Downloading WinRoute %1...": ("正在下载 WinRoute %1...", "WinRoute %1 をダウンロードしています..."),
    "Downloading WinRoute %1; WinRoute restarts once it is installed.":
        ("正在下载 WinRoute %1，安装完成后 WinRoute 会重新启动。", "WinRoute %1 をダウンロードしています。インストール後に WinRoute が再起動します。"),
    "The download is damaged (checksum mismatch).": ("下载的文件已损坏（校验和不一致）。", "ダウンロードしたファイルが壊れています（チェックサムが一致しません）。"),
    "Could not download WinRoute %1:\n%2": ("无法下载 WinRoute %1：\n%2", "WinRoute %1 をダウンロードできませんでした：\n%2"),
    "Could not prepare the update.": ("无法准备更新。", "更新を準備できませんでした。"),
    "Could not start the update.": ("无法开始更新。", "更新を開始できませんでした。"),

    # ---- proxy service (gateway) ----  ("Address:", "Port:", "Password:", "Authentication" already defined above)
    # Named "Proxy Gateway" / 代理网关 (this machine serving as a proxy) to contrast
    # with "Upstream Proxies" / 上游代理 (the proxies this machine routes out through).
    "Proxy Gateway": ("代理网关", "プロキシゲートウェイ"),
    "Let other machines reach the network through this one":
        ("让其他机器通过本机访问网络", "他のマシンがこのマシン経由でネットワークにアクセスできるようにします"),
    "Proxy gateway settings saved.": ("代理网关设置已保存。", "プロキシゲートウェイの設定を保存しました。"),
    "Proxy gateway: %1": ("代理网关：%1", "プロキシゲートウェイ：%1"),
    "Run a proxy server so other machines can reach the network through this one":
        ("开启代理功能,让其他机器通过本机访问网络", "プロキシ機能を有効にし、他のマシンがこのマシン経由でネットワークにアクセスできるようにします"),
    "Listen": ("监听", "待ち受け"),
    "0.0.0.0 (all network interfaces)": ("0.0.0.0(所有网络接口)", "0.0.0.0(すべてのネットワークインターフェース)"),
    "Outgoing connections": ("出站连接", "送信接続"),
    "Follow this machine's proxy rules": ("遵循本机的代理规则", "このマシンのプロキシルールに従う"),
    "Rules that match by application are skipped — a remote connection has no local process.":
        ("按进程(应用程序)区分的规则会被跳过——远程连接没有本地进程。",
         "アプリケーションで振り分けるルールはスキップされます（リモート接続にローカルプロセスがないため）。"),
    "Always connect directly": ("始终直接连接", "常に直接接続する"),
    "Send every connection through one proxy or chain":
        ("全部走指定的代理或代理链", "すべての接続を指定したプロキシまたはチェーン経由にする"),
    "If the selected proxy cannot connect:": ("当所选代理无法连接时:", "選択したプロキシに接続できない場合:"),
    "Connect directly": ("直接连接", "直接接続する"),
    "User name:": ("用户名:", "ユーザー名:"),
    "Leave the user name empty to allow clients without authentication.":
        ("用户名留空则允许客户端无需认证即可使用。", "ユーザー名を空にすると、認証なしでクライアントを許可します。"),
    "SOCKS5": ("SOCKS5", "SOCKS5"),
    "No proxy protocol is enabled": ("未启用任何代理协议", "有効なプロキシプロトコルがありません"),
    "%1 - not a SOCKS5 client": ("%1 - 不是 SOCKS5 客户端", "%1 - SOCKS5 クライアントではありません"),
    "Proxy gateway (%1) listening on %2:%3": ("代理网关(%1)正在监听 %2:%3", "プロキシゲートウェイ(%1)が %2:%3 で待ち受け中"),
    # gateway log / status
    "direct": ("直连", "直接"),
    "using rules": ("使用规则", "ルール使用"),
    "Direct (%1)": ("直连(%1)", "直接(%1)"),
    "proxy #%1 is missing": ("代理 #%1 不存在", "プロキシ #%1 が存在しません"),
    "chain %1 is empty": ("代理链 %1 为空", "チェーン %1 が空です"),
    "chain #%1 is missing": ("代理链 #%1 不存在", "チェーン #%1 が存在しません"),
    "no exit proxy is selected": ("未选择出口代理", "出口プロキシが選択されていません"),
    "%1 - %2 proxy unreachable, connecting directly : %3":
        ("%1 - %2 代理无法连接，改为直连：%3", "%1 - %2 プロキシに接続できないため直接接続します：%3"),
    "client offered no acceptable authentication method":
        ("客户端未提供可接受的认证方式", "クライアントが受け入れ可能な認証方式を提示しませんでした"),
    "%1 - wrong user name or password": ("%1 - 用户名或密码错误", "%1 - ユーザー名またはパスワードが違います"),
    "%1 - unsupported SOCKS5 address type": ("%1 - 不支持的 SOCKS5 地址类型", "%1 - サポートされない SOCKS5 アドレスタイプ"),
    "%1 - unsupported SOCKS5 command %2": ("%1 - 不支持的 SOCKS5 命令 %2", "%1 - サポートされない SOCKS5 コマンド %2"),
    "oversized request header": ("请求头过大", "リクエストヘッダーが大きすぎます"),
    "malformed request line": ("请求行格式错误", "リクエスト行の形式が不正です"),
    "CONNECT without a port": ("CONNECT 缺少端口", "ポートのない CONNECT"),
    "a proxy request must use an absolute http:// URL":
        ("代理请求必须使用绝对的 http:// URL", "プロキシリクエストは絶対 http:// URL を使用する必要があります"),
    "%1 - missing or wrong proxy credentials": ("%1 - 缺少或错误的代理凭据", "%1 - プロキシ認証情報がないか誤っています"),
    "%1 - %2 blocked (%3)": ("%1 - %2 已阻止(%3)", "%1 - %2 をブロック(%3)"),
    "%1 - %2 via %3": ("%1 - %2 经由 %3", "%1 - %2 を %3 経由"),
    "%1 - %2 failed : %3": ("%1 - %2 失败：%3", "%1 - %2 失敗：%3"),
    "%1 - %2": ("%1 - %2", "%1 - %2"),
    "%1 : %2": ("%1：%2", "%1：%2"),
    "%1 - %2 closed, %3 sent, %4 received, lifetime %5":
        ("%1 - %2 已关闭,发送 %3,接收 %4,存活 %5", "%1 - %2 切断、送信 %3、受信 %4、継続時間 %5"),
    "Cannot bind the proxy server's DNS resolver socket":
        ("无法绑定代理服务器的 DNS 解析套接字", "プロキシサーバーの DNS リゾルバーソケットをバインドできません"),
    "Cannot start the proxy server on %1:%2 : %3":
        ("无法在 %1:%2 上启动代理服务器：%3", "%1:%2 でプロキシサーバーを起動できません：%3"),
    "Proxy server listening on %1:%2 (%3)": ("代理服务器正在监听 %1:%2(%3)", "プロキシサーバーが %1:%2 で待ち受け中(%3)"),
    # Rules bound to a network adapter (the rule's "Advanced" dialog).
    "%1 via %2": ("%1（经 %2）", "%1（%2 経由）"),
    "%1 - %2 network adapter %3 is not available, connected through the system's default adapter":
        ("%1 - %2 网卡 %3 不可用，已通过系统默认网卡连接",
         "%1 - %2 ネットワークアダプター %3 が使えないため、システムの既定のアダプターで接続しました"),
    "network adapter %1 is not available": ("网卡 %1 不可用", "ネットワークアダプター %1 が使えません"),
    "%1 - %2 open directly via %3 (UDP)": ("%1 - %2 已经 %3 直接打开（UDP）", "%1 - %2 を %3 経由で直接開きました（UDP）"),
    # Log: the rule a connection matched and the adapter it went out through.
    "%1 - %2 matching %3 rule : open directly, adapter %4": ("%1 - %2 匹配规则 %3：直接连接，网卡 %4", "%1 - %2 ルール %3 に一致：直接接続、アダプター %4"),
    "%1 - %2 matching %3 rule : open through proxy %4:%5 %6, adapter %7": ("%1 - %2 匹配规则 %3：通过代理 %4:%5 %6 连接，网卡 %7", "%1 - %2 ルール %3 に一致：プロキシ %4:%5 %6 経由で接続、アダプター %7"),
    "%1 - %2 matching %3 rule : open through %4, adapter %5": ("%1 - %2 匹配规则 %3：通过 %4 连接，网卡 %5", "%1 - %2 ルール %3 に一致：%4 経由で接続、アダプター %5"),
    "%1 - %2 matching %3 rule : open through proxy %4:%5 SOCKS5 (UDP), adapter %6": ("%1 - %2 匹配规则 %3：通过代理 %4:%5 SOCKS5 连接（UDP），网卡 %6", "%1 - %2 ルール %3 に一致：プロキシ %4:%5 SOCKS5 経由で接続（UDP）、アダプター %6"),
    "%1 - %2 matching %3 rule : open directly (UDP), adapter %4": ("%1 - %2 匹配规则 %3：直接连接（UDP），网卡 %4", "%1 - %2 ルール %3 に一致：直接接続（UDP）、アダプター %4"),
    "%1 - %2 matching %3 rule : via %4, adapter %5": ("%1 - %2 匹配规则 %3：经由 %4，网卡 %5", "%1 - %2 ルール %3 に一致：%4 経由、アダプター %5"),
    "%1 - %2 via %3, adapter %4": ("%1 - %2 经由 %3，网卡 %4", "%1 - %2 %3 経由、アダプター %4"),
    "%1 - %2 via %3 failed : %4": ("%1 - %2 经由 %3 失败：%4", "%1 - %2 %3 経由で失敗：%4"),
    "%1 - %2 UDP could not resolve the host - %3": ("%1 - %2 UDP 无法解析主机 - %3", "%1 - %2 UDP でホストを解決できません - %3"),
    "Network interface: System Default": ("网卡：系统默认", "ネットワークインターフェイス：システムの既定"),
    "Interface: %1...": ("网卡：%1...", "インターフェイス：%1..."),
    "Network interface: %1": ("网卡：%1", "ネットワークインターフェイス：%1"),
    "Rule Network Interface": ("规则网卡", "ルールのネットワークインターフェイス"),
    "Connections matching this rule leave through this network interface: direct connections to their target, proxied ones to the first proxy.":
        ("匹配此规则的连接从这个网卡发出：直连时连接目标，走代理时连接第一个代理。",
         "このルールに一致する接続は、このネットワークインターフェイスから出ます。直接接続は接続先へ、プロキシ経由は最初のプロキシへ接続します。"),
    "System Default (chosen by the routing table)": ("系统默认（由路由表决定）", "システムの既定（ルーティングテーブルで決定）"),
    "(disconnected)": ("（未连接）", "（未接続）"),
    "%1 (not present)": ("%1（不存在）", "%1（見つかりません）"),
    "Interface:": ("网卡：", "インターフェイス："),
    "When the interface is down (disconnected):": ("网卡断开（未连接）时：", "インターフェイスが切断されているとき："),
    "Use the system default interface": ("使用系统默认网卡", "システムの既定のインターフェイスを使う"),
    "Ignore this rule (the next matching rule applies)": ("忽略此规则（由下一条匹配的规则处理）", "このルールを無視する（次に一致するルールを適用）"),
    # Traffic graph: short captions (meanings in the tooltips), clickable.
    "Down: %1 | %2": ("下行：%1 | %2", "下り：%1 | %2"),
    "Up: %1 | %2": ("上行：%1 | %2", "上り：%1 | %2"),
    "Gateway down: %1 | %2": ("网关下行：%1 | %2", "ゲートウェイ下り：%1 | %2"),
    "Gateway up: %1 | %2": ("网关上行：%1 | %2", "ゲートウェイ上り：%1 | %2"),
    "Total: %1 | %2": ("合计：%1 | %2", "合計：%1 | %2"),
    "%1\nCurrent rate | highest rate since cleared\nClick to show or hide this line":
        ("%1\n当前速率 | 清除后的最高速率\n点击显示或隐藏这条线",
         "%1\n現在の速度 | クリア後の最高速度\nクリックでこの線の表示・非表示を切り替えます"),
    "This computer's incoming traffic": ("本机的下行流量", "このコンピューターの受信トラフィック"),
    "This computer's outgoing traffic": ("本机的上行流量", "このコンピューターの送信トラフィック"),
    "Proxy gateway: traffic to the devices using it": ("代理网关：发往使用它的设备的流量", "プロキシゲートウェイ：利用する端末へのトラフィック"),
    "Proxy gateway: traffic from the devices using it": ("代理网关：来自使用它的设备的流量", "プロキシゲートウェイ：利用する端末からのトラフィック"),
    "Since cleared, this computer: %1 down | %2 up": ("清除后，本机：下行 %1 | 上行 %2", "クリア後、このコンピューター：下り %1 | 上り %2"),
    "Proxy gateway: %1 down | %2 up": ("代理网关：下行 %1 | 上行 %2", "プロキシゲートウェイ：下り %1 | 上り %2"),
    # Log lines of the proxy gateway's connections.
    "[Gateway] %1": ("[代理网关] %1", "[ゲートウェイ] %1"),
    # ---- IP filter (black/white list) ----
    "IP Filter": ("IP 黑白名单", "IP フィルター"),
    "IP Filter Rule": ("IP 黑白名单规则", "IP フィルターのルール"),
    "Block or allow traffic by IP address, port and protocol, whichever capture driver is in use.":
        ("按 IP 地址、端口和协议阻止或放行流量，与所用的拦截驱动无关。", "IP アドレス、ポート、プロトコルで通信をブロックまたは許可します。キャプチャドライバーには依存しません。"),
    "Block or allow traffic by address, port and protocol": ("按地址、端口和协议阻止或放行流量", "アドレス、ポート、プロトコルで通信をブロックまたは許可します"),
    "Rules are matched from the top and the first match decides: Block refuses the traffic, Allow lets it through. Unmatched traffic is allowed. Rules match the remote address and are enforced by Windows' own filtering platform for all traffic, WinRoute's included, whichever capture driver is in use.":
        ("规则从上到下匹配，由第一条匹配的规则决定：阻止即拒绝，放行即允许；不匹配任何规则的流量一律放行。规则匹配流量的远端地址，由 Windows 自带的过滤平台对全部流量（包括 WinRoute 自身）执行，与所用的拦截驱动无关。",
         "ルールは上から順に照合し、最初に一致したルールで決まります。ブロックは拒否、許可は通過です。どのルールにも一致しない通信は許可されます。ルールは相手側のアドレスに一致し、Windows 自身のフィルタリングプラットフォームが WinRoute 自身を含むすべての通信に適用します。キャプチャドライバーには依存しません。"),
    "One record per line, or separated by \";\": addresses[:ports[:protocol]], with several addresses or ports separated by \",\". Address: IP, CIDR block or range. Port: port or range. Protocol: tcp, udp or all. Omitted parts mean all; IPv6 with ports goes in brackets. \"#\" starts a comment.":
        ("每行一条记录，或用 \";\" 分隔，格式为 地址[:端口[:协议]]，多个地址或端口用 \",\" 分隔。地址：IP、CIDR 网段或范围；端口：端口或端口段；协议：tcp、udp 或 all。省略的部分表示全部；IPv6 后接端口时须加方括号。\"#\" 之后为注释。",
         "1 行に 1 レコード、または \";\" で区切ります。形式は アドレス[:ポート[:プロトコル]] で、複数のアドレスやポートは \",\" で区切ります。アドレス：IP、CIDR ブロック、範囲。ポート：ポートまたは範囲。プロトコル：tcp、udp、all。省略した部分はすべてを意味します。ポートを続ける IPv6 は角かっこで囲みます。\"#\" 以降はコメントです。"),
    "%1 record(s)": ("%1 条记录", "%1 件のレコード"),
    "These records are not valid:\n\n%1": ("以下记录无效：\n\n%1", "次のレコードは無効です：\n\n%1"),
    "Format: address[, address...][:port[, port...][:protocol]]\n  address: IP | IP/prefix | IP-IP    port: N | N-M    protocol: tcp | udp | all\n  one record per line or separated by \";\"; IPv6 with ports: [address, ...]:port\nExamples:":
        ("格式：地址[, 地址...][:端口[, 端口...][:协议]]\n  地址：IP | IP/前缀 | IP-IP    端口：N | N-M    协议：tcp | udp | all\n  每行一条记录，或用 \";\" 分隔；IPv6 后接端口：[地址, ...]:端口\n示例：",
         "形式：アドレス[, アドレス...][:ポート[, ポート...][:プロトコル]]\n  アドレス：IP | IP/プレフィックス | IP-IP    ポート：N | N-M    プロトコル：tcp | udp | all\n  1 行に 1 レコード、または \";\" で区切る。ポート付きの IPv6：[アドレス, ...]:ポート\n例："),
    "Please enter at least one record.": ("请至少输入一条记录。", "少なくとも 1 件のレコードを入力してください。"),
    "Block or allow traffic with chosen IP addresses and ranges, inbound and outbound, whichever capture driver is in use.":
        ("阻止或放行与指定 IP 地址和网段之间的入站、出站流量，不论使用哪种拦截驱动。",
         "指定した IP アドレスや範囲との受信・送信の通信を、どのキャプチャドライバーを使っていてもブロックまたは許可します。"),
    "Block or allow traffic with chosen addresses": ("阻止或放行与指定地址之间的流量", "指定したアドレスとの通信をブロックまたは許可します"),
    "Enable the IP &filter": ("启用 IP 黑白名单(&F)", "IP フィルターを有効にする(&F)"),
    "Rules are matched from the top, and the first rule that matches decides: Block refuses the traffic, Allow lets it through, exempting it from the Block rules below. Traffic no rule matches is allowed. A rule lists any number of addresses, CIDR blocks (10.0.0.0/8) and ranges (1.2.3.4-1.2.3.200), IPv4 or IPv6, each optionally narrowed to a port and a protocol, and matches the remote end of the traffic. Windows' own filtering platform enforces them, whichever capture driver is in use, WinRoute's own connections and the proxy gateway included.":
        ("规则从上到下匹配，由第一条匹配的规则决定：阻止即拒绝该流量，放行即允许通过，并使其不再受下方阻止规则的约束。不匹配任何规则的流量一律放行。每条规则可列出任意多个地址、CIDR 网段（10.0.0.0/8）和地址范围（1.2.3.4-1.2.3.200），支持 IPv4 和 IPv6，每项还可限定端口和协议，匹配的是流量的远端。规则由 Windows 自带的过滤平台执行，不论使用哪种拦截驱动，WinRoute 自身的连接和代理网关也不例外。",
         "ルールは上から順に照合し、最初に一致したルールで決まります。ブロックは通信を拒否し、許可は通信を通して、その下のブロックルールの対象外にします。どのルールにも一致しない通信は許可されます。ルールには任意の数のアドレス、CIDR ブロック（10.0.0.0/8）、アドレス範囲（1.2.3.4-1.2.3.200）を IPv4・IPv6 で指定でき、各項目をポートとプロトコルで絞り込めます。通信の相手側に一致します。どのキャプチャドライバーを使っていても Windows 自身のフィルタリングプラットフォームが適用し、WinRoute 自身の接続やプロキシゲートウェイも例外ではありません。"),
    "Allow": ("放行", "許可"),
    "Addresses": ("地址", "アドレス"),
    "Direction": ("方向", "方向"),
    "Direction:": ("方向：", "方向："),
    "&Add...": ("添加(&A)...", "追加(&A)..."),
    "&Edit...": ("编辑(&E)...", "編集(&E)..."),
    "C&lone": ("复制(&L)", "複製(&L)"),
    "&Remove": ("删除(&R)", "削除(&R)"),
    "%1 item(s)": ("%1 项", "%1 件"),
    "Ignored, not valid: %1": ("以下无效，已忽略：%1", "無効のため無視：%1"),
    "Addresses:": ("地址：", "アドレス："),
    "Any number of entries, separated by semicolons, commas, spaces or new lines. An entry is an address, CIDR block or range, optionally followed by :port or :port range and :tcp, :udp or :all, such as 10.0.0.0/8:443:tcp; leaving them out means every port and protocol. Put IPv6 in brackets before a port: [2001:db8::1]:443. Text after # on a line is a comment.":
        ("任意多项，以分号、逗号、空格或换行分隔。每项为地址、CIDR 网段或地址范围，后面可接 :端口 或 :端口段，以及 :tcp、:udp 或 :all，如 10.0.0.0/8:443:tcp；不写则为所有端口和协议。IPv6 后接端口时须加方括号：[2001:db8::1]:443。一行中 # 之后的文字为注释。",
         "任意の数の項目を、セミコロン、カンマ、空白、改行で区切って入力します。項目はアドレス、CIDR ブロック、アドレス範囲で、後ろに :ポート または :ポート範囲 と :tcp、:udp、:all を続けられます（例：10.0.0.0/8:443:tcp）。省略するとすべてのポートとプロトコルです。IPv6 の後にポートを書くときは角かっこで囲みます：[2001:db8::1]:443。行の # 以降はコメントです。"),
    "Block refuses the traffic. Allow lets it through, exempting it from the Block rules below.":
        ("阻止即拒绝该流量；放行即允许通过，并使其不再受下方阻止规则的约束。", "ブロックは通信を拒否します。許可は通信を通し、その下のブロックルールの対象外にします。"),
    "Outbound: traffic this computer starts (connections it opens, datagrams it sends).\nInbound: traffic started from outside (connections to this computer, datagrams it receives first).":
        ("出站：本机发起的流量（本机建立的连接、发出的数据报）。\n入站：外部发起的流量（连到本机的连接、先收到的数据报）。",
         "送信：このコンピューターが開始する通信（開く接続、送るデータグラム）。\n受信：外部から開始される通信（このコンピューターへの接続、先に受け取るデータグラム）。"),
    "Inbound and outbound": ("入站和出站", "受信と送信"),
    "Outbound only": ("仅出站", "送信のみ"),
    "Inbound only": ("仅入站", "受信のみ"),
    "These are not valid entries:\n\n%1": ("以下不是有效的项：\n\n%1", "次は有効な項目ではありません：\n\n%1"),
    "Please enter at least one entry, such as an address.": ("请至少输入一项，例如一个地址。", "少なくとも 1 つの項目（アドレスなど）を入力してください。"),
    "IP filter: off": ("IP 黑白名单：已关闭", "IP フィルター：オフ"),
    "IP filter: on, %1 rule(s) in force": ("IP 黑白名单：已开启，%1 条规则生效", "IP フィルター：オン、%1 件のルールを適用中"),
    "IP filter: %1": ("IP 黑白名单：%1", "IP フィルター：%1"),
    "IP filter: blocked traffic is not logged, as Windows' network event collection is off (\"netsh wfp set options netevents=on\" turns it on)":
        ("IP 黑白名单：Windows 的网络事件收集已关闭，无法记录拦截情况（可用 \"netsh wfp set options netevents=on\" 开启）",
         "IP フィルター：Windows のネットワークイベント収集がオフのため、遮断を記録できません（\"netsh wfp set options netevents=on\" でオンにできます）"),
    "%1 is blocked by the IP filter": ("%1 已被 IP 黑白名单阻止", "%1 は IP フィルターでブロックされています"),
    "%1 - %2 blocked by the IP filter (UDP)": ("%1 - %2 已被 IP 黑白名单阻止（UDP）", "%1 - %2 は IP フィルターでブロックされました（UDP）"),
    "%1 - %2 matching IP filter rule %3 : blocked outbound %4": ("%1 - %2 匹配 IP 黑白名单规则 %3：已阻止出站 %4", "%1 - %2 が IP フィルターのルール %3 に一致：送信 %4 をブロック"),
    "%1 - %2 matching IP filter rule %3 : blocked inbound %4": ("%1 - %2 匹配 IP 黑白名单规则 %3：已阻止入站 %4", "%1 - %2 が IP フィルターのルール %3 に一致：受信 %4 をブロック"),
    " to local port %1": ("，目标为本机端口 %1", "、宛先はこのコンピューターのポート %1"),
    " (%1 more identical blocks since the previous line, not logged separately)":
        ("（与上一条记录之间另有 %1 次相同拦截未单独记录）", "（前回の記録との間に、個別に記録していない同じ遮断がさらに %1 回）"),
    "(system)": ("（系统）", "（システム）"),
    "cannot open the Windows Filtering Platform (error %1)": ("无法打开 Windows 过滤平台（错误 %1）", "Windows フィルタリングプラットフォームを開けません（エラー %1）"),
    "cannot add the filtering sublayer (error %1)": ("无法添加过滤子层（错误 %1）", "フィルタリングのサブレイヤーを追加できません（エラー %1）"),
    "cannot start a filtering transaction (error %1)": ("无法开始过滤事务（错误 %1）", "フィルタリングのトランザクションを開始できません（エラー %1）"),
    "cannot remove a filter (error %1)": ("无法删除过滤器（错误 %1）", "フィルターを削除できません（エラー %1）"),
    "cannot add the filter for rule %1 (error %2)": ("无法为规则 %1 添加过滤器（错误 %2）", "ルール %1 のフィルターを追加できません（エラー %2）"),
    "cannot commit the filters (error %1)": ("无法提交过滤器（错误 %1）", "フィルターを確定できません（エラー %1）"),
}


def fill(ts_path, index):
    import re
    import xml.etree.ElementTree as ET
    tree = ET.parse(ts_path)
    missing, placeholder_errors = [], []
    for msg in tree.iter('message'):
        src = msg.find('source').text or ''
        tr = msg.find('translation')
        if src not in T:
            missing.append(src)
            continue
        text = T[src][index]
        if sorted(re.findall(r'%\d', src)) != sorted(re.findall(r'%\d', text)):
            placeholder_errors.append(src)
        tr.text = text
        tr.attrib.pop('type', None)
    ET.indent(tree)
    tree.write(ts_path, encoding='utf-8', xml_declaration=True)
    return missing, placeholder_errors


if __name__ == '__main__':
    import os
    here = os.path.dirname(os.path.abspath(__file__))
    ok = True
    for name, idx in (('winroute_zh_CN.ts', 0), ('winroute_ja.ts', 1)):
        missing, bad = fill(os.path.join(here, name), idx)
        print(f'{name}: {len(missing)} untranslated, {len(bad)} placeholder mismatches')
        for s in missing:
            print('  missing:', repr(s))
        for s in bad:
            print('  placeholders:', repr(s))
        ok = ok and not missing and not bad
    raise SystemExit(0 if ok else 1)
