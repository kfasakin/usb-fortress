use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum BusKind {
    Usb,
    SdMmc,
    Nvme,
    Sata,
    ScsiRaid,
    Virtual,
    Unknown,
}

impl BusKind {
    pub fn label_fr(&self) -> &'static str {
        match self {
            BusKind::Usb => "USB Externe",
            BusKind::SdMmc => "Carte SD / MMC",
            BusKind::Nvme => "NVMe Interne",
            BusKind::Sata => "SATA Interne",
            BusKind::ScsiRaid => "SCSI / RAID",
            BusKind::Virtual => "Virtuel / Image",
            BusKind::Unknown => "Inconnu",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OsLockOutcome {
    LockedByFortress,
    AlreadyLockedByOs,
    Failed(String),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum IsolationLevel {
    NotIsolated,
    OsAndWatchdog,
    WatchdogOnly(String),
}

impl IsolationLevel {
    pub fn is_isolated(&self) -> bool {
        !matches!(self, IsolationLevel::NotIsolated)
    }

    pub fn label_fr(&self) -> String {
        match self {
            IsolationLevel::NotIsolated => "Exécution autorisée".to_string(),
            IsolationLevel::OsAndWatchdog => {
                "Isolé (Verrouillage OS + Sentinelle)".to_string()
            }
            IsolationLevel::WatchdogOnly(reason) => {
                format!("Mode dégradé : Sentinelle seule ({reason})")
            }
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DriveInfo {
    /// Universal mount identifier: `"E:\\"` on Windows, `"/media/user/T7_Touch"` on Linux.
    pub mount_id: String,
    pub root_path: String,
    /// Underlying device path: `"\\\\.\\E:"` on Windows, `"/dev/sdb1"` on Linux.
    pub device_node: String,
    pub volume_label: String,
    pub file_system: String,
    pub bus_kind: BusKind,
    pub total_bytes: u64,
    pub free_bytes: u64,
    pub is_system_drive: bool,
    pub is_external_candidate: bool,
    pub is_isolated: bool,
    pub isolation_level: IsolationLevel,
}

#[derive(Debug, Clone)]
pub struct RunningProcessInfo {
    pub pid: u32,
    pub parent_pid: u32,
    pub exe_name: String,
    pub full_image_path: Option<String>,
    pub command_line: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum SignatureStatus {
    /// Cryptographically valid Authenticode signature from a trusted root
    ValidSigned,
    /// File contains a signature structure, but the cryptographic hash does NOT match!
    /// Classic proof of file infection (e.g. Floxif) or binary tampering/corruption.
    BrokenDigest,
    /// Signed, but certificate root or publisher is untrusted / expired / self-signed
    UntrustedSigner(String),
    /// No Authenticode signature present
    Unsigned,
    /// Not applicable (non-PE/MSI/ script) or could not query
    NotApplicable,
}

impl SignatureStatus {
    pub fn label_fr(&self) -> String {
        match self {
            SignatureStatus::ValidSigned => "Signature Authenticode valide & intègre".to_string(),
            SignatureStatus::BrokenDigest => {
                "SIGNATURE BRISÉE (exécutable modifié / infecté par un ver type Floxif !)".to_string()
            }
            SignatureStatus::UntrustedSigner(code) => {
                format!("Certificat non approuvé ou expiré ({code})")
            }
            SignatureStatus::Unsigned => "Non signé numériquement".to_string(),
            SignatureStatus::NotApplicable => "Non applicable".to_string(),
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PeVersionMetadata {
    pub product_name: Option<String>,
    pub file_description: Option<String>,
    pub company_name: Option<String>,
    pub original_filename: Option<String>,
    pub file_version: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    pub fn label_fr(&self) -> &'static str {
        match self {
            Severity::Info => "Info",
            Severity::Low => "Faible",
            Severity::Medium => "Moyen",
            Severity::High => "Élevé",
            Severity::Critical => "Critique",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Finding {
    pub rule_id: String,
    pub severity: Severity,
    pub title: String,
    pub details: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ThreatVerdict {
    Clean,
    Suspicious,
    RiskwareOrCrack,
    InfectedOrMalicious,
}

impl ThreatVerdict {
    pub fn label_fr(&self) -> &'static str {
        match self {
            ThreatVerdict::Clean => "Sain",
            ThreatVerdict::Suspicious => "Suspect",
            ThreatVerdict::RiskwareOrCrack => "Crack / Outil à risque",
            ThreatVerdict::InfectedOrMalicious => "Infecté / Malveillant",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ReplaceabilityTier {
    EasyFreeOfficial,
    HardwareVendorDriver,
    CommercialLicensed,
    RiskyCrackOrHacktool,
    PersonalOrUnique,
}

impl ReplaceabilityTier {
    pub fn label_fr(&self) -> &'static str {
        match self {
            ReplaceabilityTier::EasyFreeOfficial => {
                "Très facile & Gratuit (Téléchargeable officiellement / Winget)"
            }
            ReplaceabilityTier::HardwareVendorDriver => {
                "Facile & Gratuit (Pilote / Utilitaire constructeur officiel)"
            }
            ReplaceabilityTier::CommercialLicensed => {
                "Moyen (Logiciel commercial payant — licence requise ou alternative gratuite)"
            }
            ReplaceabilityTier::RiskyCrackOrHacktool => {
                "À ne pas remplacer tel quel (Crack / Activateur / Repack non sûr)"
            }
            ReplaceabilityTier::PersonalOrUnique => {
                "Critique / Personnel (Privilégier l'assainissement plutôt que la suppression)"
            }
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SoftwareIdentification {
    pub display_name: String,
    pub publisher: String,
    pub purpose_fr: String,
    pub replaceability: ReplaceabilityTier,
    pub replacement_advice_fr: String,
    pub winget_id: Option<String>,
    pub official_url: Option<String>,
    pub local_donor_filenames: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PeSectionReport {
    pub name: String,
    pub virtual_size: u32,
    pub raw_size: u32,
    pub entropy: f64,
    pub is_executable: bool,
    pub is_writable: bool,
    pub contains_entry_point: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileAnalysisReport {
    pub path: String,
    pub file_name: String,
    pub extension: String,
    pub detected_magic: String,
    pub size_bytes: u64,
    pub sha256: Option<String>,
    pub overall_entropy: f64,
    pub is_hidden_or_system: bool,
    pub signature: SignatureStatus,
    pub pe_version: Option<PeVersionMetadata>,
    pub pe_sections: Vec<PeSectionReport>,
    pub has_unauthenticated_overlay: bool,
    pub overlay_bytes: u64,
    pub defender_threat_name: Option<String>,
    pub risk_score: u32,
    pub verdict: ThreatVerdict,
    pub findings: Vec<Finding>,
    pub software_info: SoftwareIdentification,
    pub can_sanitize_surgically: bool,
    pub sanitize_strategy_fr: Option<String>,
    pub can_auto_replace: bool,
    pub scanned_at: DateTime<Utc>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum LedgerActionState {
    BackedUpOriginalStillPresent,
    QuarantinedInVault,
    SanitizedInPlace,
    ReplacedWithCleanCopy,
    PermanentlyDeleted,
    RestoredToDisk,
}

impl LedgerActionState {
    pub fn label_fr(&self) -> &'static str {
        match self {
            LedgerActionState::BackedUpOriginalStillPresent => {
                "Sauvegardé en coffre (original toujours présent à son emplacement)"
            }
            LedgerActionState::QuarantinedInVault => {
                "Isolé dans le coffre chiffré (ChaCha20-Poly1305)"
            }
            LedgerActionState::SanitizedInPlace => "Assaini chirurgicalement (sauvegarde en coffre)",
            LedgerActionState::ReplacedWithCleanCopy => {
                "Remplacé par une version saine vérifiée (original en coffre)"
            }
            LedgerActionState::PermanentlyDeleted => "Supprimé définitivement",
            LedgerActionState::RestoredToDisk => "Restauré à son emplacement d'origine",
        }
    }
}

fn default_vault_cipher_v1() -> String {
    "xor-v1".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QuarantineEntry {
    pub id: String,
    pub original_path: String,
    pub file_name: String,
    pub size_bytes: u64,
    pub sha256: String,
    pub vault_file_name: Option<String>,
    #[serde(alias = "xor_key_hex")]
    pub vault_key_hex: Option<String>,
    #[serde(default = "default_vault_cipher_v1")]
    pub vault_cipher: String,
    pub verdict: ThreatVerdict,
    pub risk_score: u32,
    pub primary_reason_fr: String,
    pub findings: Vec<Finding>,
    pub software_info: SoftwareIdentification,
    pub state: LedgerActionState,
    pub action_notes_fr: String,
    pub replacement_path: Option<String>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BlockedExecutionEvent {
    pub timestamp: DateTime<Utc>,
    pub pid: u32,
    pub process_name: String,
    pub image_path: String,
    pub command_line: String,
    pub isolated_drive: String,
    pub reason_fr: String,
    pub terminated: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SanitizeOutcome {
    pub success: bool,
    pub original_path: String,
    pub output_path: Option<String>,
    pub ledger_entry_id: Option<String>,
    pub summary_fr: String,
    pub details_fr: Vec<String>,
    pub recommends_clean_replacement: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReplaceOutcome {
    pub success: bool,
    pub target_path: String,
    pub new_clean_path: Option<String>,
    pub source_used_fr: String,
    pub clean_sha256: Option<String>,
    pub signature_status: Option<SignatureStatus>,
    pub ledger_entry_id: Option<String>,
    pub summary_fr: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DriveScanSummary {
    pub target_path: String,
    pub total_files_scanned: usize,
    pub clean_count: usize,
    pub suspicious_count: usize,
    pub riskware_count: usize,
    pub infected_count: usize,
    pub started_at: DateTime<Utc>,
    pub finished_at: DateTime<Utc>,
    pub flagged_reports: Vec<FileAnalysisReport>,
}
