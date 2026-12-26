package net.zerotrust.notes.sync

import net.zerotrust.notes.SecureNote

data class DeletedNotesRecoverySession(
    val sourceLabel: String,
    val remoteNotes: List<SecureNote>,
    val remoteDeletedIds: Set<String>,
    val deletedCandidates: List<SecureNote>,
    val selectedVersionCount: Int,
    val expiredIds: Set<String> = emptySet()
)

sealed interface NotesSyncActionOutcome {
    data class Completed(
        val message: String,
        val notes: List<SecureNote>,
        val conflictedCount: Int = 0,
        val uploadFailed: Boolean = false
    ) : NotesSyncActionOutcome

    data class RequiresDeletedNotesRecovery(
        val session: DeletedNotesRecoverySession,
        val noticeMessage: String? = null
    ) : NotesSyncActionOutcome

    data class Failure(val message: String) : NotesSyncActionOutcome
}

sealed interface NotesImportOutcome {
    data class Completed(
        val message: String,
        val notes: List<SecureNote>
    ) : NotesImportOutcome

    data class PassphraseRequired(
        val rawEnvelopeText: String
    ) : NotesImportOutcome

    data class WrongPassphrase(
        val errorMessage: String
    ) : NotesImportOutcome

    data class Failure(
        val errorMessage: String
    ) : NotesImportOutcome
}
