package net.zerotrust.authenticator.ui.screens

import android.nfc.Tag
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import net.zerotrust.authenticator.nfc.NfcCompactVaultCodec
import net.zerotrust.crypto.NfcTagHelper
import net.zerotrust.crypto.SyncKeyStore
import java.util.concurrent.atomic.AtomicBoolean

internal enum class CompactVaultAction {
    WRITE,
    READ
}

internal fun dispatchCompactVaultTag(
    tag: Tag,
    action: CompactVaultAction,
    handlingTag: AtomicBoolean,
    scope: CoroutineScope,
    encodedCards: List<NfcCompactVaultCodec.EncodedVaultCard>,
    writeIdx: Int,
    writtenUids: Set<String>,
    collectedShards: List<NfcCompactVaultCodec.ParsedVaultShard>,
    onWriteProgress: (nextIdx: Int, nextUids: Set<String>, status: String, isError: Boolean) -> Unit,
    onReadProgress: (nextShards: List<NfcCompactVaultCodec.ParsedVaultShard>, complete: Boolean, status: String, isError: Boolean) -> Unit,
    onStatus: (status: String, isError: Boolean) -> Unit
) {
    if (!handlingTag.compareAndSet(false, true)) return
    scope.launch {
        try {
            if (action == CompactVaultAction.WRITE) {
                val card = encodedCards.getOrNull(writeIdx) ?: return@launch
                val uid = NfcTagHelper.formatTagUid(tag)
                if (encodedCards.size > 1 && uid in writtenUids) {
                    onStatus("请更换下一张 NTAG216 卡片写入分卷 ${card.partIndex}/${card.totalParts}", true)
                    return@launch
                }
                when (
                    val outcome = withContext(Dispatchers.IO) {
                        NfcTagHelper.writeExternalRecordAndVerify(
                            tag = tag,
                            domain = NfcCompactVaultCodec.NDEF_DOMAIN,
                            type = NfcCompactVaultCodec.NDEF_TYPE,
                            payload = card.payloadBytes
                        )
                    }
                ) {
                    is NfcTagHelper.WriteOutcome.Success -> {
                        val nextUids = writtenUids + uid
                        val nextIdx = writeIdx + 1
                        val status = if (nextIdx >= encodedCards.size) {
                            "全部 ${encodedCards.size} 张 V2 冷备卡写入并回读校验完成"
                        } else {
                            "分卷 ${card.partIndex}/${card.totalParts} 写入成功，请贴下一张卡片"
                        }
                        onWriteProgress(nextIdx, nextUids, status, false)
                    }
                    is NfcTagHelper.WriteOutcome.InsufficientCapacity -> {
                        onStatus("卡片容量不足 (${outcome.maxBytes}B)，需 ${outcome.requiredBytes}B", true)
                    }
                    is NfcTagHelper.WriteOutcome.Error -> {
                        onStatus(outcome.message, true)
                    }
                }
            } else {
                when (
                    val readOutcome = withContext(Dispatchers.IO) {
                        NfcTagHelper.readExternalRecord(
                            tag,
                            "${NfcCompactVaultCodec.NDEF_DOMAIN}:${NfcCompactVaultCodec.NDEF_TYPE}"
                        )
                    }
                ) {
                    is NfcTagHelper.ReadOutcome.Error -> {
                        onStatus(readOutcome.message, true)
                    }
                    is NfcTagHelper.ReadOutcome.Success -> {
                        val parsed = try {
                            NfcCompactVaultCodec.parseVaultShardFrame(readOutcome.payload)
                        } finally {
                            readOutcome.wipe()
                        }
                        if (parsed.isFailure) {
                            onStatus(parsed.exceptionOrNull()?.message ?: "冷备卡解析失败", true)
                            return@launch
                        }
                        val shard = parsed.getOrThrow()
                        val first = collectedShards.firstOrNull()
                        if (first != null && (shard.setId != first.setId || shard.totalParts != first.totalParts)) {
                            shard.wipe()
                            onStatus("批次不匹配：请贴同一套冷备卡", true)
                            return@launch
                        }
                        if (collectedShards.any { it.partIndex == shard.partIndex }) {
                            shard.wipe()
                            onStatus("分卷 ${shard.partIndex}/${shard.totalParts} 已读取，请贴下一张", true)
                            return@launch
                        }
                        val updated = collectedShards + shard
                        if (updated.size < shard.totalParts) {
                            onReadProgress(updated, false, "已读取 ${updated.size}/${shard.totalParts} 张，请贴剩余卡片", false)
                        } else {
                            onReadProgress(updated, true, "已集齐全部 ${shard.totalParts} 张冷备卡，请点击下方按钮解密并进入合并管线", false)
                        }
                    }
                }
            }
        } finally {
            handlingTag.set(false)
        }
    }
}

internal suspend fun loadCompactVaultPassChars(
    useSyncKey: Boolean,
    syncKeyStore: SyncKeyStore,
    customPass: String
): Result<CharArray> = withContext(Dispatchers.IO) {
    if (useSyncKey) {
        runCatching { syncKeyStore.getOrCreateKeyChars() }
    } else {
        Result.success(customPass.toCharArray())
    }
}
