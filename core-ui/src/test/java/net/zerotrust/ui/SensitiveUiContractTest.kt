package net.zerotrust.ui

import java.io.File
import org.junit.Assert.assertTrue
import org.junit.Test

/** JVM checks of Compose call sites. Android window flags still need device verification. */
class SensitiveUiContractTest {
    private val root = generateSequence(File("").absoluteFile) { it.parentFile }
        .first { it.resolve("settings.gradle.kts").isFile }
    private val files = listOf("core-ui", "authenticator", "secure-notes").flatMap { module ->
        root.resolve("$module/src/main").walk().filter { it.extension == "kt" }.toList()
    }

    @Test
    fun sensitiveFieldsUsePasswordKeyboardWithoutAutocorrection() {
        val sensitive = Regex("(?i)value = (\\w*(?:secret|pin|pass|keyInput)\\w*),")
        var checked = 0
        for (file in files) {
            val source = file.readText()
            for (match in Regex("""(?m)^( +)(?:Outlined|Basic)?TextField\(""").findAll(source)) {
                val call = source.substring(match.range.first).substringBefore("\n${match.groupValues[1]})")
                if (!sensitive.containsMatchIn(call)) continue
                checked++
                val context = "${file.name} ${sensitive.find(call)?.value}"
                assertTrue(context, Regex("""KeyboardType\.(?:Number)?Password""").containsMatchIn(call))
                assertTrue(context, "autoCorrectEnabled = false" in call)
            }
        }
        assertTrue(checked >= 20)
    }

    @Test
    fun sheetsAndDialogsHardenTheirOwnWindows() {
        var checked = 0
        for (file in files) {
            val source = file.readText()
            for (match in Regex("""(?m)^( +)(AlertDialog|ModalBottomSheet)\(""").findAll(source)) {
                val start = source.substring(match.range.first)
                val content = if (match.groupValues[2] == "AlertDialog") {
                    start.substringBefore("\n${match.groupValues[1]})")
                } else {
                    start.substringAfter(") {").substringBefore("\n${match.groupValues[1]}}")
                }
                assertTrue(file.name, "HardenSensitiveWindow()" in content)
                checked++
            }
        }
        assertTrue(checked >= 20)
    }

    @Test
    fun bothAppsDropPendingClipboardDataOnLockAndReleaseStripsLogging() {
        for (name in listOf("AuthenticatorViewModel.kt", "NotesViewModel.kt")) {
            val source = files.single { it.name == name }.readText()
            assertTrue(name, "SecureClipboard.clearOnLock(" in source)
            assertTrue(name, "override fun onCleared()" in source)
        }
        val rules = root.resolve("core-crypto/consumer-rules.pro").readText()
        for (method in listOf("v", "d", "i", "w", "e", "wtf", "println")) {
            assertTrue(method, "public static int $method(...)" in rules)
        }
    }

    @Test
    fun restoreAndPlaintextActionsUseTheReauthenticationGate() {
        fun source(name: String) = files.single { it.name == name }.readText()
        val auth = source("AuthenticatorScreen.kt")
        for (operation in listOf("pullSelectedVersions", "applyResolvedMergePlan", "importNfcCompactAccounts")) {
            assertTrue(operation, "requireReAuth(ReAuthAction.RESTORE_VAULT) { viewModel.$operation" in auth)
        }
        val notes = source("NotesSheetsHost.kt")
        assertTrue("ReAuthAction.RESTORE_VAULT) { viewModel.applyDeletedNotesRecovery" in notes)
        assertTrue("ReAuthAction.PERMANENT_DELETE" in notes)
        val transfer = source("TokenTransferActions.kt")
        assertTrue("requireReAuth(ReAuthAction.EXPORT_PLAIN_URIS, onExport)" in transfer)
        assertTrue("确认导出明文密钥" in transfer)
        val editor = source("KeepNoteEditorScreen.kt")
        assertTrue("ReAuthAction.EXPORT_PLAIN_NOTE" in editor)
        assertTrue("onRequestPrivacyReAuth(ReAuthAction.EXPORT_ENCRYPTED_BACKUP)" in editor)
        assertTrue("onRequestPrivacyReAuth(ReAuthAction.CHANGE_NOTE_EXPIRY)" in editor)
        assertTrue("ReAuthAction.RESTORE_VAULT" in source("ZeroTrustLockScreen.kt"))
        assertTrue("ReAuthAction.RESTORE_VAULT, onImportLocalBackup" in source("SyncBackupCenterScreen.kt"))
    }

    @Test
    fun emergencyKitIsSharedReauthenticatedAndRevokedByEachOwner() {
        fun source(name: String) = files.single { it.name == name }.readText()
        val action = source("EmergencyKitAction.kt")
        assertTrue("requireReAuth(ReAuthAction.EXPORT_EMERGENCY_KIT)" in action)
        assertTrue("CreateDocument(\"application/pdf\")" in action)
        assertTrue("HardenSensitiveWindow()" in action)
        assertTrue("include by remember { mutableStateOf(false)" in action)
        assertTrue("EmergencyKitAction(emergencyKit" in source("SyncBackupCenterScreen.kt"))
        for (app in listOf("NotesViewModel.kt", "AuthenticatorViewModel.kt")) {
            val owner = source(app)
            assertTrue("emergencyKit.clear()" in owner)
            assertTrue("override fun onCleared()" in owner)
        }
    }
}
