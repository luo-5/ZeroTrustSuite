package net.zerotrust.notes.ui

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import net.zerotrust.notes.NotesVaultEncoding
import net.zerotrust.notes.NotesVaultRepository
import net.zerotrust.notes.SecureNote

internal data class NoteWrite(val notes: List<SecureNote>, val error: String?)

/** Caller holds mutationMutex. Never publish an uncommitted list to the board. */
internal suspend fun NotesVaultRepository.writeNotes(
    next: List<SecureNote>,
    permanent: Set<String> = emptySet()
): NoteWrite {
    val deleted = getDeletedNoteIds() + permanent
    saveNotes(next, deleted)
    val error = if (isLocked()) "金库已锁定" else getLastVaultError()
    if (error == null && permanent.isNotEmpty()) mergeDeletedNoteIds(permanent)
    return NoteWrite(loadNotes(), error)
}

internal suspend fun NotesVaultRepository.writeEditorSnapshot(snapshot: SecureNote): NoteWrite {
    val current = loadNotes().toMutableList()
    if (snapshot.id in getExpiredNoteIds()) return NoteWrite(current, "记事已到期")
    val index = current.indexOfFirst { it.id == snapshot.id }
    if (snapshot.isEffectivelyBlank()) {
        if (index < 0) return NoteWrite(current, null)
        current.removeAt(index)
    } else if (index < 0) current.add(0, snapshot) else current[index] = snapshot
    return writeNotes(current)
}

internal suspend fun NotesVaultRepository.checkImageBudget(snapshot: SecureNote) = withContext(Dispatchers.IO) {
    mutationMutex.withLock {
        check(!isLocked()) { "金库已锁定" }
        val next = loadNotes().filterNot { it.id == snapshot.id } + snapshot
        NotesVaultEncoding.requireFits(next, getDeletedNoteIds(), getExpiredNoteIds())
    }
}
