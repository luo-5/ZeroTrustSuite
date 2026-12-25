package net.zerotrust.ui

import net.zerotrust.ui.nfc.NfcValidationResult
import net.zerotrust.ui.nfc.NfcWizardOperation
import net.zerotrust.ui.nfc.NfcWizardStep
import net.zerotrust.ui.nfc.NfcWizardValidator
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class NfcWizardValidationTest {

    @Test
    fun isBareSingleCardBlocked_enforcesPassphraseOn1Of1() {
        assertTrue(
            NfcWizardValidator.isBareSingleCardBlocked(
                threshold = 1,
                usePassphraseHardening = false
            )
        )
        assertTrue(
            NfcWizardValidator.isBareSingleCardBlocked(
                threshold = 1,
                usePassphraseHardening = true,
                passphraseChars = "   ".toCharArray()
            )
        )
        assertFalse(
            NfcWizardValidator.isBareSingleCardBlocked(
                threshold = 1,
                usePassphraseHardening = true,
                passphraseChars = "Pass1234".toCharArray()
            )
        )
        assertFalse(
            NfcWizardValidator.isBareSingleCardBlocked(
                threshold = 2,
                usePassphraseHardening = false
            )
        )
    }

    @Test
    fun validateStep2Config_blocksDangerousOrInvalidInputsAndAcceptsValidOnes() {
        // 1-of-1 without passphrase must be rejected
        val bare1of1 = NfcWizardValidator.validateStep2Config(
            operation = NfcWizardOperation.BACKUP_SHAMIR_KEY,
            threshold = 1,
            totalShares = 1,
            usePassphraseHardening = false,
            passphraseChars = CharArray(0),
            passphraseConfirmChars = CharArray(0),
            enableReversibleWriteProtect = false,
            writeProtectPwdChars = CharArray(0),
            writeProtectPwdConfirmChars = CharArray(0)
        )
        assertTrue(bare1of1 is NfcValidationResult.Invalid)
        assertTrue((bare1of1 as NfcValidationResult.Invalid).reason.contains("1-of-1"))

        // Too-short passphrase must be rejected
        val shortPass = NfcWizardValidator.validateStep2Config(
            operation = NfcWizardOperation.BACKUP_SHAMIR_KEY,
            threshold = 2,
            totalShares = 3,
            usePassphraseHardening = true,
            passphraseChars = "12345".toCharArray(),
            passphraseConfirmChars = "12345".toCharArray(),
            enableReversibleWriteProtect = false,
            writeProtectPwdChars = CharArray(0),
            writeProtectPwdConfirmChars = CharArray(0)
        )
        assertTrue(shortPass is NfcValidationResult.Invalid)

        // Mismatched passphrase confirmation must be rejected
        val mismatchPass = NfcWizardValidator.validateStep2Config(
            operation = NfcWizardOperation.BACKUP_SHAMIR_KEY,
            threshold = 2,
            totalShares = 3,
            usePassphraseHardening = true,
            passphraseChars = "SecretPass1".toCharArray(),
            passphraseConfirmChars = "SecretPass2".toCharArray(),
            enableReversibleWriteProtect = false,
            writeProtectPwdChars = CharArray(0),
            writeProtectPwdConfirmChars = CharArray(0)
        )
        assertTrue(mismatchPass is NfcValidationResult.Invalid)

        // Invalid threshold / totalShares bounds
        val badBounds = NfcWizardValidator.validateStep2Config(
            operation = NfcWizardOperation.BACKUP_SHAMIR_KEY,
            threshold = 4,
            totalShares = 3,
            usePassphraseHardening = true,
            passphraseChars = "SecretPass1".toCharArray(),
            passphraseConfirmChars = "SecretPass1".toCharArray(),
            enableReversibleWriteProtect = false,
            writeProtectPwdChars = CharArray(0),
            writeProtectPwdConfirmChars = CharArray(0)
        )
        assertTrue(badBounds is NfcValidationResult.Invalid)

        // Reversible write protect enabled with short password must be rejected
        val shortWritePwd = NfcWizardValidator.validateStep2Config(
            operation = NfcWizardOperation.BACKUP_SHAMIR_KEY,
            threshold = 2,
            totalShares = 3,
            usePassphraseHardening = true,
            passphraseChars = "SecretPass1".toCharArray(),
            passphraseConfirmChars = "SecretPass1".toCharArray(),
            enableReversibleWriteProtect = true,
            writeProtectPwdChars = "123".toCharArray(),
            writeProtectPwdConfirmChars = "123".toCharArray()
        )
        assertTrue(shortWritePwd is NfcValidationResult.Invalid)

        // Valid 1-of-1 with passphrase + reversible write protection
        val valid1of1 = NfcWizardValidator.validateStep2Config(
            operation = NfcWizardOperation.BACKUP_SHAMIR_KEY,
            threshold = 1,
            totalShares = 1,
            usePassphraseHardening = true,
            passphraseChars = "StrongNfcPass!".toCharArray(),
            passphraseConfirmChars = "StrongNfcPass!".toCharArray(),
            enableReversibleWriteProtect = true,
            writeProtectPwdChars = "9527".toCharArray(),
            writeProtectPwdConfirmChars = "9527".toCharArray()
        )
        assertEquals(NfcValidationResult.Valid, valid1of1)

        // Valid 2-of-3 without passphrase
        val valid2of3Plain = NfcWizardValidator.validateStep2Config(
            operation = NfcWizardOperation.BACKUP_SHAMIR_KEY,
            threshold = 2,
            totalShares = 3,
            usePassphraseHardening = false,
            passphraseChars = CharArray(0),
            passphraseConfirmChars = CharArray(0),
            enableReversibleWriteProtect = false,
            writeProtectPwdChars = CharArray(0),
            writeProtectPwdConfirmChars = CharArray(0)
        )
        assertEquals(NfcValidationResult.Valid, valid2of3Plain)
    }

    @Test
    fun canAdvanceToStep_andDeriveNtagPwdBytesWorkAsExpected() {
        val blockedByNfcOff = NfcWizardValidator.canAdvanceToStep(
            current = NfcWizardStep.STEP_2_SECURITY,
            target = NfcWizardStep.STEP_3_TAP_PROGRESS,
            operation = NfcWizardOperation.BACKUP_SHAMIR_KEY,
            step2Validation = NfcValidationResult.Valid,
            nfcReady = false
        )
        assertTrue(blockedByNfcOff is NfcValidationResult.Invalid)

        val blockedByInvalidConfig = NfcWizardValidator.canAdvanceToStep(
            current = NfcWizardStep.STEP_2_SECURITY,
            target = NfcWizardStep.STEP_3_TAP_PROGRESS,
            operation = NfcWizardOperation.BACKUP_SHAMIR_KEY,
            step2Validation = NfcValidationResult.Invalid("error"),
            nfcReady = true
        )
        assertTrue(blockedByInvalidConfig is NfcValidationResult.Invalid)

        val allowedRestore = NfcWizardValidator.canAdvanceToStep(
            current = NfcWizardStep.STEP_1_PLAN,
            target = NfcWizardStep.STEP_3_TAP_PROGRESS,
            operation = NfcWizardOperation.RESTORE_SHAMIR_KEY,
            step2Validation = NfcValidationResult.Invalid("ignored for restore"),
            nfcReady = true
        )
        assertEquals(NfcValidationResult.Valid, allowedRestore)

        val exact4 = NfcWizardValidator.deriveNtagPwdBytes("9527".toCharArray())
        assertArrayEquals("9527".toByteArray(Charsets.UTF_8), exact4)

        val longerPwd1 = NfcWizardValidator.deriveNtagPwdBytes("LongProtectPass!".toCharArray())
        val longerPwd2 = NfcWizardValidator.deriveNtagPwdBytes("LongProtectPass!".toCharArray())
        assertEquals(4, longerPwd1.size)
        assertArrayEquals(longerPwd1, longerPwd2)
    }

    @Test
    fun previousStep_skipsUnusedStep2ForRestoreMode() {
        assertEquals(
            NfcWizardStep.STEP_1_PLAN,
            NfcWizardValidator.previousStep(
                current = NfcWizardStep.STEP_3_TAP_PROGRESS,
                operation = NfcWizardOperation.RESTORE_SHAMIR_KEY
            )
        )
        assertEquals(
            NfcWizardStep.STEP_2_SECURITY,
            NfcWizardValidator.previousStep(
                current = NfcWizardStep.STEP_3_TAP_PROGRESS,
                operation = NfcWizardOperation.BACKUP_SHAMIR_KEY
            )
        )
        assertEquals(
            NfcWizardStep.STEP_1_PLAN,
            NfcWizardValidator.previousStep(
                current = NfcWizardStep.STEP_2_SECURITY,
                operation = NfcWizardOperation.BACKUP_SHAMIR_KEY
            )
        )
        assertEquals(
            null,
            NfcWizardValidator.previousStep(
                current = NfcWizardStep.STEP_1_PLAN,
                operation = NfcWizardOperation.RESTORE_SHAMIR_KEY
            )
        )
    }
}
