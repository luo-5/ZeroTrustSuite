package net.zerotrust.crypto

import android.app.Activity
import android.content.Context
import android.view.WindowManager
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * 验证 RuntimeSecurityAuditor.findActivity 与 hasFlagSecureOverride 分支逻辑。
 */
class RuntimeSecurityAuditorTest {

    @Test
    fun resolveFlagSecure_honorsOverrideAndWindowFlags() {
        assertTrue(
            RuntimeSecurityAuditor.resolveFlagSecure(
                hasFlagSecureOverride = true,
                windowFlags = 0
            )
        )
        assertFalse(
            RuntimeSecurityAuditor.resolveFlagSecure(
                hasFlagSecureOverride = false,
                windowFlags = WindowManager.LayoutParams.FLAG_SECURE
            )
        )
        assertTrue(
            RuntimeSecurityAuditor.resolveFlagSecure(
                hasFlagSecureOverride = null,
                windowFlags = WindowManager.LayoutParams.FLAG_SECURE
            )
        )
        assertFalse(
            RuntimeSecurityAuditor.resolveFlagSecure(
                hasFlagSecureOverride = null,
                windowFlags = 0
            )
        )
        assertFalse(
            RuntimeSecurityAuditor.resolveFlagSecure(
                hasFlagSecureOverride = null,
                windowFlags = null
            )
        )
    }

    @Test
    fun findActivity_andRunAuditSignaturesExposed() {
        val findMethod = RuntimeSecurityAuditor::class.java.getMethod("findActivity", Context::class.java)
        assertNotNull(findMethod)
        assertEquals(Activity::class.java, findMethod.returnType)

        val runAuditMethod = RuntimeSecurityAuditor::class.java.methods.firstOrNull {
            it.name == "runAudit" && it.parameterTypes.size == 4
        }
        assertNotNull("runAudit 必须提供 hasFlagSecureOverride 参数", runAuditMethod)
        assertEquals(java.lang.Boolean::class.java, runAuditMethod!!.parameterTypes[3])
    }
}
