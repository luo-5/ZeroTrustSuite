package net.zerotrust.notes.ui.screens

import androidx.activity.compose.BackHandler
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.material3.DrawerValue
import androidx.compose.material3.ModalDrawerSheet
import androidx.compose.material3.ModalNavigationDrawer
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.rememberDrawerState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.launch
import net.zerotrust.notes.KeepDrawerSection
import net.zerotrust.notes.NotePrivacyPolicy
import net.zerotrust.notes.SecureNote
import net.zerotrust.notes.currentKeepPalette
import net.zerotrust.notes.ui.NotesRoute
import net.zerotrust.notes.ui.NotesSheet
import net.zerotrust.notes.ui.NotesUiState
import net.zerotrust.notes.ui.NotesViewModel
import net.zerotrust.notes.ui.components.KeepBottomQuickBar
import net.zerotrust.notes.ui.components.KeepEmptyStateView
import net.zerotrust.notes.ui.components.KeepFloatingSearchBar
import net.zerotrust.notes.ui.components.KeepNavigationDrawerContent
import net.zerotrust.notes.ui.components.KeepNoteGridCanvas
import net.zerotrust.ui.components.VaultCorruptionBanner
import net.zerotrust.ui.security.ReAuthAction

@Composable
fun KeepMainBoardScreen(
    uiState: NotesUiState,
    viewModel: NotesViewModel,
    snackbarHostState: SnackbarHostState,
    onImportBackupOrNote: () -> Unit,
    onRequestReAuth: (ReAuthAction, () -> Unit) -> Unit,
    onRequestPinSetupIfNeeded: (() -> Unit) -> Unit
) {
    val palette = currentKeepPalette()
    val coroutineScope = rememberCoroutineScope()
    val drawerState = rememberDrawerState(initialValue = DrawerValue.Closed)
    val isSelectionMode = uiState.selectedNoteIds.isNotEmpty()

    fun runProtectedBatchAction(targetIds: Set<String>, action: () -> Unit) {
        val hasLockedHidden = uiState.notes.any {
            it.id in targetIds && NotePrivacyPolicy.isNoteLockedHidden(it, uiState.sessionUnlockedNoteIds)
        }
        if (hasLockedHidden) {
            onRequestReAuth(ReAuthAction.UNLOCK_PRIVATE_NOTE, action)
        } else {
            action()
        }
    }

    BackHandler(
        enabled = isSelectionMode ||
            uiState.searchQuery.isNotEmpty() ||
            uiState.selectedColorFilter != null ||
            uiState.currentSection != KeepDrawerSection.NOTES
    ) {
        when {
            isSelectionMode -> viewModel.clearSelection()
            uiState.searchQuery.isNotEmpty() -> viewModel.updateSearchQuery("")
            uiState.selectedColorFilter != null -> viewModel.selectColorFilter(null)
            uiState.currentSection != KeepDrawerSection.NOTES -> viewModel.resetFiltersToAllNotes()
        }
    }

    val visibleDrawerLabels = remember(uiState.notes, uiState.customLabels, uiState.sessionUnlockedNoteIds) {
        NotePrivacyPolicy.visibleDrawerLabels(
            notes = uiState.notes,
            customLabels = uiState.customLabels,
            sessionUnlockedIds = uiState.sessionUnlockedNoteIds
        )
    }

    val filteredNotes = remember(
        uiState.notes,
        uiState.currentSection,
        uiState.selectedLabelFilter,
        uiState.selectedColorFilter,
        uiState.searchQuery,
        uiState.sortOrder,
        uiState.sessionUnlockedNoteIds
    ) {
        val matched = uiState.notes.filter { note ->
            NotePrivacyPolicy.matchesFilter(
                note = note,
                section = uiState.currentSection,
                selectedLabel = uiState.selectedLabelFilter,
                selectedColor = uiState.selectedColorFilter,
                searchQuery = uiState.searchQuery,
                sessionUnlockedIds = uiState.sessionUnlockedNoteIds
            )
        }
        NotePrivacyPolicy.sortNotes(
            notes = matched,
            sortOrder = uiState.sortOrder,
            sessionUnlockedIds = uiState.sessionUnlockedNoteIds
        )
    }

    val pinnedNotes = remember(filteredNotes, uiState.currentSection, uiState.sessionUnlockedNoteIds) {
        if (uiState.currentSection == KeepDrawerSection.TRASH) emptyList()
        else filteredNotes.filter { NotePrivacyPolicy.showAsPinned(it, uiState.sessionUnlockedNoteIds) }
    }
    val otherNotes = remember(filteredNotes, uiState.currentSection, uiState.sessionUnlockedNoteIds) {
        if (uiState.currentSection == KeepDrawerSection.TRASH) filteredNotes
        else filteredNotes.filterNot { NotePrivacyPolicy.showAsPinned(it, uiState.sessionUnlockedNoteIds) }
    }

    ModalNavigationDrawer(
        drawerState = drawerState,
        drawerContent = {
            ModalDrawerSheet(
                drawerContainerColor = palette.drawerBg,
                drawerContentColor = palette.textPrimary,
                modifier = Modifier.width(304.dp)
            ) {
                KeepNavigationDrawerContent(
                    currentSection = uiState.currentSection,
                    selectedLabel = uiState.selectedLabelFilter,
                    visibleLabels = visibleDrawerLabels,
                    notesCount = uiState.notes.count { !it.isArchived && !it.isTrashed },
                    lockedCount = uiState.notes.count { it.isLocked && !it.isTrashed },
                    archiveCount = uiState.notes.count { it.isArchived && !it.isTrashed },
                    trashCount = uiState.notes.count { it.isTrashed },
                    onSelectSection = { section, label ->
                        viewModel.selectSection(section, label)
                        coroutineScope.launch { drawerState.close() }
                    },
                    onAddLabelClick = {
                        coroutineScope.launch { drawerState.close() }
                        viewModel.openSheet(NotesSheet.NewLabelDialog)
                    },
                    onOpenSyncCenter = {
                        coroutineScope.launch { drawerState.close() }
                        viewModel.navigateTo(NotesRoute.SyncCenter)
                    },
                    onOpenNfcWizard = {
                        coroutineScope.launch { drawerState.close() }
                        viewModel.navigateTo(NotesRoute.NfcWizard)
                    },
                    onImportBackup = {
                        coroutineScope.launch { drawerState.close() }
                        onImportBackupOrNote()
                    },
                    onOpenSecurityCenter = {
                        coroutineScope.launch { drawerState.close() }
                        viewModel.navigateTo(NotesRoute.SecurityCenter)
                    }
                )
            }
        }
    ) {
        Scaffold(
            containerColor = palette.background,
            snackbarHost = { SnackbarHost(hostState = snackbarHostState) },
            bottomBar = {
                KeepBottomQuickBar(
                    onNewChecklist = {
                        viewModel.createNewNote(true, false, colorKey = "DEFAULT", initialTag = uiState.selectedLabelFilter)
                    },
                    onNewLockedNote = {
                        onRequestPinSetupIfNeeded {
                            viewModel.createNewNote(false, true, colorKey = "SAND", initialTag = uiState.selectedLabelFilter)
                        }
                    },
                    onNewCredentialTemplate = {
                        onRequestPinSetupIfNeeded {
                            viewModel.createNewNote(
                                isChecklist = false,
                                isLocked = true,
                                templateTitle = "密钥与应急恢复码",
                                templateBody = "服务名称：\n登录账号：\n备用恢复码：\n1. \n2. ",
                                colorKey = "FOG",
                                initialTag = "2FA恢复码"
                            )
                        }
                    },
                    onNewTextNote = {
                        val createLocked = uiState.currentSection == KeepDrawerSection.LOCKED
                        val action = {
                            viewModel.createNewNote(
                                isChecklist = false,
                                isLocked = createLocked,
                                colorKey = uiState.selectedColorFilter ?: "DEFAULT",
                                initialTag = uiState.selectedLabelFilter
                            )
                        }
                        if (createLocked) onRequestPinSetupIfNeeded(action) else action()
                    }
                )
            }
        ) { innerPadding ->
            Column(
                modifier = Modifier
                    .fillMaxSize()
                    .padding(innerPadding)
            ) {
                uiState.vaultError?.let { errorMsg ->
                    VaultCorruptionBanner(
                        errorMessage = errorMsg,
                        hasPreOpSnapshot = uiState.canUndoLastSync,
                        snapshotTimestampMs = uiState.preOpSnapshotTimestampMs,
                        onRestorePreOpSnapshot = { onRequestReAuth(ReAuthAction.RESTORE_VAULT, viewModel::restorePreOpSnapshot) },
                        onOpenBackupRecovery = { viewModel.navigateTo(NotesRoute.SyncCenter) },
                        onRequestAuthenticatedReset = {
                            onRequestReAuth(ReAuthAction.RESET_CORRUPT_VAULT) {
                                viewModel.clearVaultErrorAndReset()
                            }
                        },
                        modifier = Modifier.padding(horizontal = 14.dp, vertical = 6.dp)
                    )
                }

                if (isSelectionMode) {
                    BoardSelectionBarHost(
                        uiState = uiState,
                        viewModel = viewModel,
                        onRunProtectedBatchAction = ::runProtectedBatchAction,
                        onRequestReAuth = onRequestReAuth,
                        onRequestPinSetupIfNeeded = onRequestPinSetupIfNeeded
                    )
                } else {
                    KeepFloatingSearchBar(
                        searchQuery = uiState.searchQuery,
                        onSearchQueryChange = viewModel::updateSearchQuery,
                        currentSection = uiState.currentSection,
                        selectedLabel = uiState.selectedLabelFilter,
                        isGridView = uiState.isGridView,
                        isSyncing = uiState.isSyncing,
                        autoSync = uiState.autoSync,
                        onOpenDrawer = { coroutineScope.launch { drawerState.open() } },
                        onToggleGridView = viewModel::toggleGridView,
                        onSyncNow = viewModel::syncNow,
                        onOpenSyncCenter = { viewModel.navigateTo(NotesRoute.SyncCenter) },
                        onImportBackupOrNote = onImportBackupOrNote,
                        onOpenNfcWizard = { viewModel.navigateTo(NotesRoute.NfcWizard) },
                        onOpenSecurityCenter = { viewModel.navigateTo(NotesRoute.SecurityCenter) },
                        onLockNow = { viewModel.lockVaultNow(isManualTrigger = true) }
                    )
                }

                BoardFilterAndSortHeader(
                    uiState = uiState,
                    filteredCount = filteredNotes.size,
                    onEmptyTrash = {
                        val trashedIds = uiState.notes.filter { it.isTrashed }.map { it.id }.toSet()
                        runProtectedBatchAction(trashedIds) {
                            viewModel.openSheet(NotesSheet.ConfirmEmptyTrash)
                        }
                    },
                    onResetFilters = viewModel::resetFiltersToAllNotes,
                    onToggleColorBar = viewModel::toggleColorFilterBar,
                    onCycleSort = viewModel::cycleSortOrder
                )

                if (uiState.showColorFilterBar || uiState.selectedColorFilter != null) {
                    ColorFilterStrip(
                        selectedColorFilter = uiState.selectedColorFilter,
                        onSelectColor = viewModel::selectColorFilter,
                        onClearAll = { viewModel.selectColorFilter(null); viewModel.toggleColorFilterBar() }
                    )
                }

                if (uiState.currentSection == KeepDrawerSection.TRASH) {
                    TrashRetentionNotice(palette = palette)
                }

                if (filteredNotes.isEmpty()) {
                    KeepEmptyStateView(
                        currentSection = uiState.currentSection,
                        hasSearch = uiState.searchQuery.isNotEmpty() || uiState.selectedColorFilter != null
                    )
                } else {
                    KeepNoteGridCanvas(
                        pinnedNotes = pinnedNotes,
                        otherNotes = otherNotes,
                        isGridView = uiState.isGridView,
                        selectedNoteIds = uiState.selectedNoteIds,
                        sessionUnlockedNoteIds = uiState.sessionUnlockedNoteIds,
                        highlightQuery = uiState.searchQuery,
                        onNoteClick = { note, isLockedHidden ->
                            if (isSelectionMode) {
                                viewModel.toggleNoteSelection(note.id)
                            } else if (isLockedHidden) {
                                onRequestReAuth(ReAuthAction.UNLOCK_PRIVATE_NOTE) {
                                    viewModel.unlockNoteInSession(note.id)
                                    viewModel.openNoteInEditor(note)
                                }
                            } else {
                                viewModel.openNoteInEditor(note)
                            }
                        },
                        onNoteLongClick = { note -> viewModel.toggleNoteSelection(note.id) },
                        onToggleChecklistItem = { note, itemId, newChecked ->
                            if (NotePrivacyPolicy.isNoteLockedHidden(note, uiState.sessionUnlockedNoteIds)) {
                                onRequestReAuth(ReAuthAction.UNLOCK_PRIVATE_NOTE) {
                                    viewModel.unlockNoteInSession(note.id)
                                }
                            } else {
                                val updatedChecklist = note.checklistItems.map { item ->
                                    if (item.id == itemId) item.copy(isChecked = newChecked) else item
                                }
                                val updatedNote = note.copy(
                                    checklistItems = updatedChecklist,
                                    content = SecureNote.checklistToContent(updatedChecklist),
                                    updatedAt = System.currentTimeMillis()
                                )
                                viewModel.mutateNotes { list -> list.map { if (it.id == note.id) updatedNote else it } }
                            }
                        },
                        onTagClick = { tag -> viewModel.selectSection(KeepDrawerSection.LABEL, tag) },
                        modifier = Modifier.weight(1f)
                    )
                }
            }
        }
    }
}
