package net.zerotrust.ui.security

import net.zerotrust.crypto.PinAttemptLimiter

fun PinAttemptLimiter.checkLockoutState(): PinAttemptLimiter.Status = getStatus()

fun PinAttemptLimiter.resetOnSuccess() = recordSuccess()
