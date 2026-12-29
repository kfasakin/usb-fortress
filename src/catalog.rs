use crate::models::{PeVersionMetadata, ReplaceabilityTier, SoftwareIdentification};
use std::path::Path;

struct KnownSoftwareRule {
    keywords: &'static [&'static str],
    display_name: &'static str,
    publisher: &'static str,
    purpose_fr: &'static str,
    replaceability: ReplaceabilityTier,
    advice_fr: &'static str,
    winget_id: Option<&'static str>,
    official_url: Option<&'static str>,
    donor_files: &'static [&'static str],
}

const KNOWN_CATALOG: &[KnownSoftwareRule] = &[
    KnownSoftwareRule {
        keywords: &["samsungportablessd", "samsung magician"],
        display_name: "Samsung Portable SSD / Magician",
        publisher: "Samsung Electronics",
        purpose_fr: "Utilitaire officiel embarqué sur les SSD Samsung (T5/T7/T9) permettant de déverrouiller le chiffrement matériel par mot de passe/empreinte et mettre à jour le firmware.",
        replaceability: ReplaceabilityTier::HardwareVendorDriver,
        advice_fr: "Très facile à remplacer gratuitement depuis le site officiel Samsung Semiconductor (Samsung Magician / Portable SSD Software).",
        winget_id: Some("Samsung.SamsungMagician"),
        official_url: Some("https://semiconductor.samsung.com/consumer-storage/support/tools/"),
        donor_files: &["SamsungPortableSSD_Setup_Win_1.0.exe", "SamsungMagician.exe"],
    },
    KnownSoftwareRule {
        keywords: &["asusfancontrolservice", "aacextcard", "aac3572mbhal", "armoury crate"],
        display_name: "Service Matériel ASUS (Ventilation / Aura / HAL)",
        publisher: "ASUSTeK Computer Inc.",
        purpose_fr: "Service système officiel ASUS contrôlant la courbe des ventilateurs de la carte mère et l'éclairage matériel RGB.",
        replaceability: ReplaceabilityTier::HardwareVendorDriver,
        advice_fr: "Remplaçable gratuitement en réinstallant Armoury Crate / MyASUS ou le pilote ASUS System Control Interface depuis le support officiel ASUS.",
        winget_id: None,
        official_url: Some("https://www.asus.com/fr/support/"),
        donor_files: &["AsusFanControlService.exe"],
    },
    KnownSoftwareRule {
        keywords: &["brynsvc", "brmonitor", "browny02", "controlcenter4"],
        display_name: "Service Réseau & Imprimante Brother (BrYNSvc)",
        publisher: "Brother Industries, Ltd.",
        purpose_fr: "Service d'arrière-plan Brother permettant la numérisation réseau et la surveillance du niveau d'encre des imprimantes Brother.",
        replaceability: ReplaceabilityTier::HardwareVendorDriver,
        advice_fr: "Remplaçable gratuitement via le pack officiel 'Pilotes et logiciels complets' sur le support Brother.",
        winget_id: None,
        official_url: Some("https://support.brother.com/"),
        donor_files: &["BrYNSvc.exe", "BrMonitor.dll"],
    },
    KnownSoftwareRule {
        keywords: &["defendercontrol"],
        display_name: "Defender Control (Désactivateur d'antivirus)",
        publisher: "Sordum / Repack tiers",
        purpose_fr: "Outil conçu pour forcer la désactivation totale de Microsoft Defender. Très fréquemment détourné ou fourni avec des malwares pour couper les défenses du PC.",
        replaceability: ReplaceabilityTier::RiskyCrackOrHacktool,
        advice_fr: "Déconseillé : ne pas réinstaller. Gardez Microsoft Defender actif et utilisez les exclusions ciblées si nécessaire.",
        winget_id: None,
        official_url: None,
        donor_files: &[],
    },
    KnownSoftwareRule {
        keywords: &["aact", "autokms", "kmspico", "kmsauto", "kms_vl_all"],
        display_name: "Activateur KMS non officiel (HackTool)",
        publisher: "Tiers non vérifié",
        purpose_fr: "Outil d'activation détournée émulant un serveur KMS pour Windows ou Office.",
        replaceability: ReplaceabilityTier::RiskyCrackOrHacktool,
        advice_fr: "À ne pas exécuter depuis une archive ancienne (vecteur fréquent de chevaux de Troie).",
        winget_id: None,
        official_url: None,
        donor_files: &[],
    },
    KnownSoftwareRule {
        keywords: &["ccleaner"],
        display_name: "CCleaner",
        publisher: "Piriform / Gen Digital",
        purpose_fr: "Utilitaire de nettoyage des fichiers temporaires Windows, caches navigateurs et entrées de démarrage.",
        replaceability: ReplaceabilityTier::EasyFreeOfficial,
        advice_fr: "Remplaçable en 1 clic gratuitement via Winget ou le site officiel ccleaner.com (ou par BleachBit, open-source).",
        winget_id: Some("Piriform.CCleaner"),
        official_url: Some("https://www.ccleaner.com/fr-fr/ccleaner/download"),
        donor_files: &["CCleaner64.exe", "CCleaner.exe"],
    },
    KnownSoftwareRule {
        keywords: &["rufus"],
        display_name: "Rufus",
        publisher: "Pete Batard (Akeo)",
        purpose_fr: "Outil gratuit open-source servant à créer des clés USB démarrables (bootables) à partir d'images ISO Windows ou Linux.",
        replaceability: ReplaceabilityTier::EasyFreeOfficial,
        advice_fr: "Très facile à remplacer gratuitement et automatiquement via Winget ou rufus.ie.",
        winget_id: Some("Rufus.Rufus"),
        official_url: Some("https://rufus.ie/fr/"),
        donor_files: &["rufus.exe"],
    },
    KnownSoftwareRule {
        keywords: &["crystaldiskinfo"],
        display_name: "CrystalDiskInfo",
        publisher: "Crystal Dew World",
        purpose_fr: "Outil open-source de diagnostic matériel affichant l'état de santé S.M.A.R.T. et la température des SSD et disques durs.",
        replaceability: ReplaceabilityTier::EasyFreeOfficial,
        advice_fr: "Très facile à remplacer gratuitement via Winget ou crystalmark.info.",
        winget_id: Some("CrystalDewWorld.CrystalDiskInfo"),
        official_url: Some("https://crystalmark.info/en/software/crystaldiskinfo/"),
        donor_files: &["DiskInfo64.exe", "DiskInfo32.exe"],
    },
    KnownSoftwareRule {
        keywords: &["filezilla"],
        display_name: "FileZilla Client",
        publisher: "Tim Kosse",
        purpose_fr: "Client FTP / SFTP open-source permettant de transférer des fichiers vers des serveurs distants ou hébergements Web.",
        replaceability: ReplaceabilityTier::EasyFreeOfficial,
        advice_fr: "Remplaçable automatiquement via Winget (sans les publicités de l'ancien installateur 'sponsored-setup').",
        winget_id: Some("TimKosse.FileZilla.Client"),
        official_url: Some("https://filezilla-project.org/"),
        donor_files: &["filezilla.exe"],
    },
    KnownSoftwareRule {
        keywords: &["winrar"],
        display_name: "WinRAR",
        publisher: "win.rar GmbH / RARLAB",
        purpose_fr: "Gestionnaire d'archives compressées (.rar, .zip, .7z).",
        replaceability: ReplaceabilityTier::EasyFreeOfficial,
        advice_fr: "Remplaçable en 1 clic via Winget (ou par 7-Zip, 100 % gratuit et open-source).",
        winget_id: Some("RARLab.WinRAR"),
        official_url: Some("https://www.rarlab.com/"),
        donor_files: &["WinRAR.exe"],
    },
    KnownSoftwareRule {
        keywords: &["7-zip", "7zsetup", "7z.exe"],
        display_name: "7-Zip",
        publisher: "Igor Pavlov",
        purpose_fr: "Compresseur et décompresseur d'archives libre et gratuit haute performance.",
        replaceability: ReplaceabilityTier::EasyFreeOfficial,
        advice_fr: "Remplaçable gratuitement en 1 clic via Winget.",
        winget_id: Some("7zip.7zip"),
        official_url: Some("https://www.7-zip.org/"),
        donor_files: &["7zFM.exe", "7z.exe"],
    },
    KnownSoftwareRule {
        keywords: &["vlc"],
        display_name: "VLC Media Player",
        publisher: "VideoLAN",
        purpose_fr: "Lecteur multimédia universel open-source (vidéos MKV, MP4, 4K, flux réseau).",
        replaceability: ReplaceabilityTier::EasyFreeOfficial,
        advice_fr: "Remplaçable gratuitement en 1 clic via Winget ou videolan.org.",
        winget_id: Some("VideoLAN.VLC"),
        official_url: Some("https://www.videolan.org/"),
        donor_files: &["vlc.exe"],
    },
    KnownSoftwareRule {
        keywords: &["foxit"],
        display_name: "Foxit PDF Reader / Editor",
        publisher: "Foxit Software",
        purpose_fr: "Lecteur et éditeur de documents PDF.",
        replaceability: ReplaceabilityTier::EasyFreeOfficial,
        advice_fr: "La version Foxit PDF Reader officielle est gratuite et installable automatiquement via Winget (évitez les archives crackées de la version Editor Pro).",
        winget_id: Some("Foxit.FoxitReader"),
        official_url: Some("https://www.foxit.com/fr/pdf-reader/"),
        donor_files: &["FoxitPDFReader.exe", "FoxitReader.exe"],
    },
    KnownSoftwareRule {
        keywords: &["vmware-player", "vmware workstation"],
        display_name: "VMware Workstation / Player",
        publisher: "Broadcom / VMware",
        purpose_fr: "Hyperviseur permettant de faire tourner des machines virtuelles (Linux, Windows Server) sur votre PC.",
        replaceability: ReplaceabilityTier::EasyFreeOfficial,
        advice_fr: "VMware Workstation Pro est désormais gratuit pour un usage personnel chez Broadcom, ou installable via Winget.",
        winget_id: Some("VMware.WorkstationPlayer"),
        official_url: Some("https://www.vmware.com/products/desktop-hypervisor.html"),
        donor_files: &["vmplayer.exe", "vmware.exe"],
    },
    KnownSoftwareRule {
        keywords: &["equalizerapo"],
        display_name: "Equalizer APO",
        publisher: "Jonas Thedering",
        purpose_fr: "Égaliseur audio paramétrique système haute précision pour Windows.",
        replaceability: ReplaceabilityTier::EasyFreeOfficial,
        advice_fr: "Logiciel libre remplaçable gratuitement via Winget ou SourceForge officiel.",
        winget_id: Some("EqualizerAPO.EqualizerAPO"),
        official_url: Some("https://sourceforge.net/projects/equalizerapo/"),
        donor_files: &["Editor.exe"],
    },
    KnownSoftwareRule {
        keywords: &["asio4all"],
        display_name: "ASIO4ALL",
        publisher: "Michael Tippmann",
        purpose_fr: "Pilote audio universel basse latence ASIO utilisé pour la MAO (FL Studio, Ableton, etc.).",
        replaceability: ReplaceabilityTier::EasyFreeOfficial,
        advice_fr: "Gratuit et téléchargeable officiellement sur asio4all.org ou via Winget.",
        winget_id: Some("MichaelTippmann.ASIO4ALL"),
        official_url: Some("https://asio4all.org/"),
        donor_files: &["asio4all.dll"],
    },
    KnownSoftwareRule {
        keywords: &["glasswire"],
        display_name: "GlassWire",
        publisher: "GlassWire",
        purpose_fr: "Moniteur visuel d'activité réseau et pare-feu pour Windows.",
        replaceability: ReplaceabilityTier::EasyFreeOfficial,
        advice_fr: "Installateur officiel gratuit disponible via Winget ou glasswire.com.",
        winget_id: Some("GlassWire.GlassWire"),
        official_url: Some("https://www.glasswire.com/"),
        donor_files: &["GlassWire.exe"],
    },
    KnownSoftwareRule {
        keywords: &["gyazo"],
        display_name: "Gyazo",
        publisher: "Nota Inc.",
        purpose_fr: "Outil rapide de capture d'écran et de GIF avec partage de lien instantané.",
        replaceability: ReplaceabilityTier::EasyFreeOfficial,
        advice_fr: "Gratuit et remplaçable en 1 clic via Winget (ou par ShareX, open-source).",
        winget_id: Some("Gyazo.Gyazo"),
        official_url: Some("https://gyazo.com/"),
        donor_files: &["GyStation.exe"],
    },
    KnownSoftwareRule {
        keywords: &["whatsapp"],
        display_name: "WhatsApp Desktop",
        publisher: "WhatsApp / Meta",
        purpose_fr: "Client officiel de messagerie WhatsApp pour Windows.",
        replaceability: ReplaceabilityTier::EasyFreeOfficial,
        advice_fr: "Gratuit via le Microsoft Store ou Winget.",
        winget_id: Some("WhatsApp.WhatsApp"),
        official_url: Some("https://www.whatsapp.com/download"),
        donor_files: &["WhatsApp.exe"],
    },
    KnownSoftwareRule {
        keywords: &["wampserver"],
        display_name: "WampServer",
        publisher: "Alter Way / Otomatic",
        purpose_fr: "Environnement de développement Web local sous Windows (Apache, PHP, MySQL/MariaDB).",
        replaceability: ReplaceabilityTier::EasyFreeOfficial,
        advice_fr: "Gratuit et remplaçable facilement via Winget ou wampserver.aviatechno.net.",
        winget_id: Some("WampServer.WampServer"),
        official_url: Some("https://wampserver.aviatechno.net/"),
        donor_files: &["wampmanager.exe"],
    },
    KnownSoftwareRule {
        keywords: &["nox_setup", "noxplayer"],
        display_name: "NoxPlayer",
        publisher: "BigNox",
        purpose_fr: "Émulateur Android pour PC permettant de lancer des jeux et applications mobiles.",
        replaceability: ReplaceabilityTier::EasyFreeOfficial,
        advice_fr: "Gratuit sur bignox.com (attention aux offres publicitaires groupées lors de l'installation).",
        winget_id: None,
        official_url: Some("https://www.bignox.com/"),
        donor_files: &["Nox.exe"],
    },
    KnownSoftwareRule {
        keywords: &["poweriso"],
        display_name: "PowerISO",
        publisher: "Power Software Ltd",
        purpose_fr: "Outil de création, montage et extraction de fichiers images disques (.iso, .daa, .bin).",
        replaceability: ReplaceabilityTier::EasyFreeOfficial,
        advice_fr: "Téléchargeable sur poweriso.com ou via Winget (Windows 10/11 monte déjà les ISO nativement d'un double-clic).",
        winget_id: Some("PowerSoftware.PowerISO"),
        official_url: Some("https://www.poweriso.com/"),
        donor_files: &["PowerISO.exe"],
    },
    KnownSoftwareRule {
        keywords: &["sdi_rus", "snappy driver"],
        display_name: "Snappy Driver Installer (SDI)",
        publisher: "SDI Team",
        purpose_fr: "Gestionnaire portable d'installation hors-ligne de pilotes matériels Windows.",
        replaceability: ReplaceabilityTier::EasyFreeOfficial,
        advice_fr: "Préférez 'Snappy Driver Installer Origin' (SDIO) open-source et garanti sans adware.",
        winget_id: Some("GlennDelahoy.SnappyDriverInstallerOrigin"),
        official_url: Some("https://www.glenn.delahoy.com/snappy-driver-installer-origin/"),
        donor_files: &[],
    },
    KnownSoftwareRule {
        keywords: &["iobituninstaller", "advanced systemcare", "advanced_systemcare"],
        display_name: "Utilitaire IObit (Uninstaller / Advanced SystemCare)",
        publisher: "IObit",
        purpose_fr: "Outil de désinstallation de programmes et d'optimisation Windows.",
        replaceability: ReplaceabilityTier::EasyFreeOfficial,
        advice_fr: "Version gratuite officielle disponible via Winget (ou remplaçable par Bulk Crap Uninstaller, open-source et sans publicité).",
        winget_id: Some("IObit.Uninstaller"),
        official_url: Some("https://www.iobit.com/"),
        donor_files: &["IObitUninstaler.exe"],
    },
    KnownSoftwareRule {
        keywords: &["aomei", "partition assistant"],
        display_name: "AOMEI Partition Assistant",
        publisher: "AOMEI International",
        purpose_fr: "Gestionnaire de partitions de disques durs/SSD (redimensionnement, clonage, formatage).",
        replaceability: ReplaceabilityTier::EasyFreeOfficial,
        advice_fr: "L'édition Standard officielle est gratuite et remplaçable via Winget.",
        winget_id: Some("AOMEI.PartitionAssistant"),
        official_url: Some("https://www.diskpart.com/fr/"),
        donor_files: &["PartAssist.exe"],
    },
    KnownSoftwareRule {
        keywords: &["mediacreationtool"],
        display_name: "Outil de création de support Microsoft Windows",
        publisher: "Microsoft Corporation",
        purpose_fr: "Utilitaire officiel Microsoft téléchargeant une image ISO propre de Windows 10/11 et créant une clé USB d'installation.",
        replaceability: ReplaceabilityTier::EasyFreeOfficial,
        advice_fr: "Téléchargeable gratuitement à tout moment sur le site officiel de Microsoft.",
        winget_id: None,
        official_url: Some("https://www.microsoft.com/fr-fr/software-download/"),
        donor_files: &[],
    },
    KnownSoftwareRule {
        keywords: &["flstudio", "fl studio", "fl-studio"],
        display_name: "FL Studio (MAO / Production Musicale)",
        publisher: "Image-Line",
        purpose_fr: "Station de travail audio numérique (DAW) complète pour composer, arranger, enregistrer et mixer de la musique.",
        replaceability: ReplaceabilityTier::CommercialLicensed,
        advice_fr: "Logiciel commercial payant : l'installateur officiel d'essai/complet est téléchargeable librement sur image-line.com (évitez les anciens cracks .reg ou exécutables modifiés).",
        winget_id: Some("ImageLine.FLStudio"),
        official_url: Some("https://www.image-line.com/fl-studio-download/"),
        donor_files: &["FL64.exe", "FL.exe"],
    },
    KnownSoftwareRule {
        keywords: &["refx_nexus", "xfer_ott"],
        display_name: "Plugin Audio VST (MAO)",
        publisher: "Xfer Records / reFX",
        purpose_fr: "Effet ou synthétiseur virtuel VST utilisé dans un logiciel de MAO comme FL Studio (Xfer OTT est un compresseur multibande gratuit ; Nexus est un synthétiseur commercial).",
        replaceability: ReplaceabilityTier::CommercialLicensed,
        advice_fr: "Xfer OTT est 100 % gratuit sur xferrecords.com ; Nexus nécessite un compte reFX Cloud officiel.",
        winget_id: None,
        official_url: Some("https://xferrecords.com/freeware"),
        donor_files: &[],
    },
    KnownSoftwareRule {
        keywords: &["vegas pro", "magix_vegas"],
        display_name: "MAGIX VEGAS Pro",
        publisher: "MAGIX Software GmbH",
        purpose_fr: "Logiciel professionnel de montage vidéo et audio multipiste.",
        replaceability: ReplaceabilityTier::CommercialLicensed,
        advice_fr: "Logiciel commercial payant (alternative gratuite de niveau studio recommandée : DaVinci Resolve).",
        winget_id: None,
        official_url: Some("https://www.vegascreativesoftware.com/"),
        donor_files: &["vegas180.exe"],
    },
    KnownSoftwareRule {
        keywords: &["adobe photoshop", "adobe after effects", "adobe animate", "adobe captivate", "suite adobe"],
        display_name: "Application Adobe Creative Cloud",
        publisher: "Adobe Inc.",
        purpose_fr: "Logiciel de création graphique, retouche photo, animation ou effets visuels de la suite Adobe.",
        replaceability: ReplaceabilityTier::CommercialLicensed,
        advice_fr: "Logiciel sous abonnement commercial via Adobe Creative Cloud (alternatives gratuites : GIMP/Krita pour Photoshop, Blender/DaVinci Resolve pour After Effects).",
        winget_id: None,
        official_url: Some("https://www.adobe.com/fr/"),
        donor_files: &[],
    },
    KnownSoftwareRule {
        keywords: &["office_pro_plus", "proplus2019", "proplus2021"],
        display_name: "Microsoft Office Professionnel Plus",
        publisher: "Microsoft Corporation",
        purpose_fr: "Suite bureautique complète (Word, Excel, PowerPoint, Outlook).",
        replaceability: ReplaceabilityTier::CommercialLicensed,
        advice_fr: "Les archives Office issues de sites tiers comme GetIntoPC sont extrêmement risquées : téléchargez uniquement l'image officielle depuis Microsoft (ou utilisez LibreOffice gratuitement).",
        winget_id: Some("TheDocumentFoundation.LibreOffice"),
        official_url: Some("https://setup.office.com/"),
        donor_files: &[],
    },
    KnownSoftwareRule {
        keywords: &["symsrv.dll"],
        display_name: "Bibliothèque symsrv.dll (Cible fréquente du ver Floxif)",
        publisher: "Suspect hors SDK Microsoft",
        purpose_fr: "Dans un SDK de débogage Microsoft légitime, sert à charger les symboles de débogage. Lorsqu'il est déposé dans Common Files\\System ou via AppInit_DLLs sans signature Microsoft valide, il s'agit de la charge virale principale du cheval de Troie Floxif !",
        replaceability: ReplaceabilityTier::RiskyCrackOrHacktool,
        advice_fr: "NE JAMAIS RESTAURER une version non signée par Microsoft : c'est le module d'injection du virus Floxif.",
        winget_id: None,
        official_url: None,
        donor_files: &[],
    },
];

/// Identifies what a file serves for and how easily it can be replaced,
/// combining PE VersionInfo resources, filename patterns, and parent path context.
pub fn identify_software(
    path: &Path,
    extension_lower: &str,
    pe_meta: Option<&PeVersionMetadata>,
) -> SoftwareIdentification {
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("inconnu");
    let full_path_str = path.to_string_lossy();

    let mut haystack = format!("{} {}", file_name, full_path_str).to_ascii_lowercase();
    if let Some(m) = pe_meta {
        if let Some(p) = &m.product_name {
            haystack.push(' ');
            haystack.push_str(&p.to_ascii_lowercase());
        }
        if let Some(d) = &m.file_description {
            haystack.push(' ');
            haystack.push_str(&d.to_ascii_lowercase());
        }
        if let Some(c) = &m.company_name {
            haystack.push(' ');
            haystack.push_str(&c.to_ascii_lowercase());
        }
        if let Some(o) = &m.original_filename {
            haystack.push(' ');
            haystack.push_str(&o.to_ascii_lowercase());
        }
    }

    let is_warez_repack = haystack.contains("getintopc")
        || haystack.contains("taiwebs")
        || haystack.contains("igetintopc")
        || haystack.contains("filecr")
        || haystack.contains("+ crack")
        || haystack.contains("crack.reg")
        || haystack.contains("keygen");

    for rule in KNOWN_CATALOG {
        if rule.keywords.iter().any(|kw| haystack.contains(kw)) {
            let replaceability = rule.replaceability;
            let mut advice = rule.advice_fr.to_string();
            let mut purpose = rule.purpose_fr.to_string();

            if is_warez_repack && replaceability != ReplaceabilityTier::RiskyCrackOrHacktool {
                purpose.push_str(
                    " (Attention : cet exemplaire provient d'un repack/crack tiers à haut risque d'infection.)",
                );
                if rule.winget_id.is_some() {
                    advice = format!(
                        "Remplacez immédiatement cette archive douteuse par la version officielle propre ! {}",
                        rule.advice_fr
                    );
                }
            }

            let mut donors: Vec<String> =
                rule.donor_files.iter().map(|s| (*s).to_string()).collect();
            if matches!(extension_lower, "exe" | "dll") && !donors.iter().any(|d| d.eq_ignore_ascii_case(file_name)) {
                donors.push(file_name.to_string());
            }

            return SoftwareIdentification {
                display_name: rule.display_name.to_string(),
                publisher: rule.publisher.to_string(),
                purpose_fr: purpose,
                replaceability,
                replacement_advice_fr: advice,
                winget_id: rule.winget_id.map(|s| s.to_string()),
                official_url: rule.official_url.map(|s| s.to_string()),
                local_donor_filenames: donors,
            };
        }
    }

    // Check generic warez repack if no specific app rule matched
    if is_warez_repack {
        return SoftwareIdentification {
            display_name: format!("Archive / Exécutable Crack ou Repack ({file_name})"),
            publisher: "Source non officielle (Repack / Warez)".to_string(),
            purpose_fr: "Installateur modifié ou outil de crack téléchargé depuis un site de redistribution tiers non fiable (vecteur principal de trojans et d'infecteurs comme Floxif).".to_string(),
            replaceability: ReplaceabilityTier::RiskyCrackOrHacktool,
            replacement_advice_fr: "Ne pas restaurer tel quel : privilégiez le téléchargement de l'installateur officiel directement chez l'éditeur ou une alternative open-source.".to_string(),
            winget_id: None,
            official_url: None,
            local_donor_filenames: vec![],
        };
    }

    // Dynamic identification from PE VersionInfo metadata when available!
    if let Some(m) = pe_meta {
        let prod = m
            .product_name
            .clone()
            .or_else(|| m.file_description.clone())
            .unwrap_or_else(|| file_name.to_string());
        let comp = m
            .company_name
            .clone()
            .unwrap_or_else(|| "Éditeur non renseigné".to_string());
        let desc = m
            .file_description
            .clone()
            .unwrap_or_else(|| "Exécutable ou bibliothèque Windows".to_string());
        let ver = m
            .file_version
            .as_deref()
            .map(|v| format!(" (version {v})"))
            .unwrap_or_default();

        let mut donors = vec![file_name.to_string()];
        if let Some(orig) = &m.original_filename {
            if !donors.iter().any(|d| d.eq_ignore_ascii_case(orig)) {
                donors.push(orig.clone());
            }
        }

        return SoftwareIdentification {
            display_name: format!("{prod}{ver}"),
            publisher: comp.clone(),
            purpose_fr: format!(
                "Programme ou composant Windows « {desc} » faisant partie de « {prod} » (édité par {comp})."
            ),
            replaceability: ReplaceabilityTier::EasyFreeOfficial,
            replacement_advice_fr: format!(
                "Peut être remplacé en réinstallant « {prod} » depuis le site officiel de {comp} ou en cherchant un fichier sain identique signé sur le PC."
            ),
            winget_id: None,
            official_url: None,
            local_donor_filenames: donors,
        };
    }

    // Fallback classification by file extension / type
    match extension_lower {
        "exe" | "msi" | "scr" | "com" | "cpl" => SoftwareIdentification {
            display_name: format!("Programme exécutable ({file_name})"),
            publisher: "Inconnu (sans métadonnées PE)".to_string(),
            purpose_fr: "Exécutable ou installateur Windows dépourvu de fiche d'identité éditeur.".to_string(),
            replaceability: ReplaceabilityTier::EasyFreeOfficial,
            replacement_advice_fr: "Si c'est un utilitaire connu, retéléchargez-le depuis son site officiel. Un exécutable sans métadonnées ni signature sur clé USB est souvent suspect.".to_string(),
            winget_id: None,
            official_url: None,
            local_donor_filenames: vec![file_name.to_string()],
        },
        "dll" | "sys" | "ocx" => SoftwareIdentification {
            display_name: format!("Bibliothèque / Pilote binaire ({file_name})"),
            publisher: "Inconnu".to_string(),
            purpose_fr: "Bibliothèque dynamique (.dll) ou pilote (.sys) chargé par un programme Windows.".to_string(),
            replaceability: ReplaceabilityTier::HardwareVendorDriver,
            replacement_advice_fr: "Remplaçable en réinstallant proprement le logiciel parent ou depuis un fichier sain signé présent dans Program Files.".to_string(),
            winget_id: None,
            official_url: None,
            local_donor_filenames: vec![file_name.to_string()],
        },
        "lnk" => SoftwareIdentification {
            display_name: format!("Raccourci Windows ({file_name})"),
            publisher: "Shell Windows / Externe".to_string(),
            purpose_fr: "Fichier raccourci pointant vers un dossier ou exécutant une ligne de commande. Souvent utilisé par les vers USB pour masquer vos vrais dossiers.".to_string(),
            replaceability: ReplaceabilityTier::PersonalOrUnique,
            replacement_advice_fr: "Utilisez la fonction « Assainir » : elle supprime le raccourci piégé et réaffiche automatiquement votre vrai dossier caché sans aucune perte de données !".to_string(),
            winget_id: None,
            official_url: None,
            local_donor_filenames: vec![],
        },
        "bat" | "cmd" | "ps1" | "vbs" | "js" | "hta" | "reg" => SoftwareIdentification {
            display_name: format!("Script ou configuration Registre ({file_name})"),
            publisher: "Script local / Utilisateur".to_string(),
            purpose_fr: "Script d'automatisation ou fichier de modification du Registre Windows.".to_string(),
            replaceability: ReplaceabilityTier::PersonalOrUnique,
            replacement_advice_fr: "Si ce script est à vous, utilisez « Assainir » pour neutraliser uniquement les commandes dangereuses tout en conservant le reste de votre script.".to_string(),
            winget_id: None,
            official_url: None,
            local_donor_filenames: vec![],
        },
        "zip" | "rar" | "7z" => SoftwareIdentification {
            display_name: format!("Archive compressée ({file_name})"),
            publisher: "Archive".to_string(),
            purpose_fr: "Archive regroupant plusieurs fichiers ou un logiciel compressé.".to_string(),
            replaceability: ReplaceabilityTier::PersonalOrUnique,
            replacement_advice_fr: "Pour les archives .zip contenant à la fois vos documents et un exécutable infecté, utilisez « Assainir » pour reconstruire une archive propre en retirant uniquement les menaces !".to_string(),
            winget_id: None,
            official_url: None,
            local_donor_filenames: vec![],
        },
        _ => SoftwareIdentification {
            display_name: file_name.to_string(),
            publisher: "Fichier de données utilisateur".to_string(),
            purpose_fr: "Document, média ou fichier de données personnel.".to_string(),
            replaceability: ReplaceabilityTier::PersonalOrUnique,
            replacement_advice_fr: "Fichier personnel : privilégiez toujours l'assainissement (retrait de flux ADS cachés ou correction d'extension) pour ne perdre aucune donnée.".to_string(),
            winget_id: None,
            official_url: None,
            local_donor_filenames: vec![],
        },
    }
}
