# 🚀 NTFSJournalParser - Analyseur de Journal USN NTFS


**Auteur** : Ayi NEDJIMI
**Licence** : MIT
**Plateforme** : Windows (Win32 GUI)

# 🚀 Exécuter en tant qu'administrateur

## 📋 Description

NTFSJournalParser est un outil forensique professionnel qui analyse le **$UsnJrnl** (USN Journal NTFS) pour créer une timeline complète des opérations sur le système de fichiers. Il permet de reconstituer l'historique des créations, modifications et suppressions de fichiers, essentiel pour les investigations forensiques.


## ✨ Fonctionnalités principales

### Analyse USN Journal
- **Sélection de volume** : Support de tous les volumes NTFS (C:, D:, etc.)
- **Accès direct** : Utilisation des APIs bas niveau (FSCTL_QUERY_USN_JOURNAL, FSCTL_READ_USN_JOURNAL)
- **Parsing complet** : Extraction de toutes les entrées USN_RECORD du journal

### Informations extraites
- **FileReferenceNumber** : Identifiant unique du fichier dans la MFT
- **ParentFileReferenceNumber** : Référence au dossier parent
- **TimeStamp** : Date et heure précise de l'opération
- **Reason** : Type d'opération effectuée (voir détails ci-dessous)
- **FileName** : Nom du fichier concerné
- **USN** : Numéro de séquence unique de l'entrée

### Types d'opérations détectées
- **USN_REASON_FILE_CREATE** : Création de fichier
- **USN_REASON_FILE_DELETE** : Suppression de fichier
- **USN_REASON_DATA_OVERWRITE** : Écrasement de données
- **USN_REASON_DATA_EXTEND** : Extension de données
- **USN_REASON_DATA_TRUNCATION** : Troncature de données
- **USN_REASON_RENAME_OLD_NAME** : Ancien nom lors d'un renommage
- **USN_REASON_RENAME_NEW_NAME** : Nouveau nom lors d'un renommage
- **USN_REASON_SECURITY_CHANGE** : Modification des permissions
- **USN_REASON_EA_CHANGE** : Modification des attributs étendus
- **USN_REASON_CLOSE** : Fermeture de fichier

### Timeline forensique
- **Tri chronologique** : Affichage par ordre chronologique décroissant
- **Reconstruction d'activité** : Vision complète de l'activité disque
- **Export CSV** : Export de la timeline au format CSV UTF-8

### Filtrage (à venir)
- Plage de dates personnalisée
- Filtrage par type d'opération
- Recherche par extension de fichier
- Recherche par nom de fichier


## Interface utilisateur

### Contrôles principaux
1. **Combo Volume** : Sélection du volume NTFS à analyser
2. **Bouton "Parser Journal"** : Lance l'analyse du journal USN
3. **Bouton "Filtrer"** : Applique des filtres sur les résultats
4. **Bouton "Exporter Timeline"** : Exporte la timeline au format CSV
5. **Barre de progression** : Indicateur visuel pendant le parsing
6. **ListView** : Affichage des entrées USN avec colonnes :
   - Timestamp (date/heure)
   - Fichier (nom)
   - Raison (type d'opération)
   - ParentFRN (référence dossier parent)
   - SourceInfo (informations supplémentaires)
7. **Journal de log** : Messages d'information et d'erreur


## Compilation

### Prérequis
- Visual Studio 2019/2022 avec outils C++
- Windows SDK (10.0 ou supérieur)
- Support Unicode

### Compilation automatique
```batch
go.bat
```

### Compilation manuelle
```batch
cl.exe /nologo /W4 /EHsc /O2 /D_UNICODE /DUNICODE /FeNTFSJournalParser.exe NTFSJournalParser.cpp ^
    kernel32.lib user32.lib gdi32.lib comctl32.lib comdlg32.lib shlwapi.lib
```


## 🚀 Utilisation

### Lancement
**IMPORTANT** : L'outil doit être exécuté avec des privilèges administrateur pour accéder au journal USN.

```batch
NTFSJournalParser.exe
```

### Procédure d'analyse
1. Sélectionnez le volume à analyser dans le menu déroulant (ex: C:)
2. Cliquez sur "Parser Journal"
3. Attendez la fin de l'analyse (la barre de progression s'affiche)
4. Consultez les résultats dans la liste
5. Utilisez les filtres si nécessaire
6. Exportez la timeline au format CSV

### Exemple de workflow forensique
```
1. Incident détecté sur C: le 2025-10-18
2. Lancer NTFSJournalParser en admin
3. Sélectionner volume C:
4. Parser le journal
5. Filtrer les opérations entre 2025-10-17 et 2025-10-19
6. Rechercher les suppressions de fichiers (FILE_DELETE)
7. Identifier les fichiers suspects supprimés
8. Exporter la timeline pour rapport
9. Croiser avec d'autres artefacts (Prefetch, Amcache)
```


## Architecture technique

### APIs Windows utilisées
- **CreateFile** : Ouverture du handle du volume (`\\.\C:`)
- **DeviceIoControl** : Communication avec le driver NTFS
  - `FSCTL_QUERY_USN_JOURNAL` : Récupération des informations du journal
  - `FSCTL_READ_USN_JOURNAL` : Lecture des entrées USN
- **CloseHandle** : Fermeture sécurisée des handles

### Structures de données
```cpp
typedef struct {
    DWORD RecordLength;         // Taille de l'entrée
    WORD MajorVersion;
    WORD MinorVersion;
    DWORDLONG FileReferenceNumber;
    DWORDLONG ParentFileReferenceNumber;
    USN Usn;
    LARGE_INTEGER TimeStamp;
    DWORD Reason;               // Masque des opérations
    DWORD SourceInfo;
    DWORD SecurityId;
    DWORD FileAttributes;
    WORD FileNameLength;
    WORD FileNameOffset;
    WCHAR FileName[1];          // Nom en Unicode
} USN_RECORD;
```

### Gestion mémoire
- **RAII** : Utilisation de `HandleGuard` pour la gestion automatique des handles
- **Smart pointers** : `std::unique_ptr` pour les buffers de lecture
- **Vecteurs STL** : Stockage efficace des entrées USN

### Threading
- **Thread séparé** : Le parsing s'effectue dans un thread dédié pour ne pas bloquer l'UI
- **Synchronisation** : Flag `g_parsing` pour éviter les analyses concurrentes
- **UI responsive** : L'interface reste réactive pendant l'analyse


## Format d'export CSV

```csv
Timestamp,Fichier,Raison,ParentFRN,SourceInfo
2025-10-20 14:30:15,document.docx,"Écrasement données, Fermeture",0x5000000000AB12,USN: 123456789
2025-10-20 14:29:03,malware.exe,"Création fichier",0x5000000000CD34,USN: 123456788
2025-10-20 14:28:50,secret.txt,"Suppression fichier",0x5000000000EF56,USN: 123456787
```

**Encodage** : UTF-8 avec BOM
**Séparateur** : Virgule
**Guillemets** : Champs texte encadrés par des guillemets


## 🚀 Cas d'usage forensiques

### 1. Investigation de malware
- Identifier les fichiers créés lors d'une infection
- Tracer les modifications de fichiers système
- Détecter les suppressions de logs

### 2. Enquête sur fuite de données
- Voir quels fichiers ont été accédés/copiés
- Identifier les timestamps de création de fichiers suspects
- Corréler avec les connexions USB (voir USBForensics)

### 3. Analyse post-incident
- Reconstruction de la timeline d'attaque
- Identification des fichiers effacés par l'attaquant
- Détection des modifications de configuration

### 4. Audit de conformité
- Vérification des accès aux fichiers sensibles
- Traçabilité des modifications
- Preuves d'intégrité


## Limitations connues

### Limitations techniques
- **Taille du journal** : Limitée par la configuration NTFS (typiquement 32-128 MB)
- **Rotation** : Les anciennes entrées sont écrasées lorsque le journal est plein
- **Privilèges** : Nécessite des droits administrateur
- **Performance** : Peut prendre plusieurs minutes sur des journaux volumineux

### Limitations de l'implémentation
- **Limite démo** : 100 000 entrées maximum pour éviter les blocages
- **Filtres basiques** : Filtres avancés en développement
- **Pas de résolution de chemins complets** : Affiche uniquement les noms de fichiers
- **MFT non parsée** : Pas de résolution des FileReferenceNumber vers les chemins complets


## Améliorations futures

### Court terme
- Implémentation des filtres avancés (dates, raisons, extensions)
- Export en JSON et XML
- Recherche en temps réel dans les résultats
- Copie d'entrées sélectionnées dans le presse-papier

### Moyen terme
- Parsing de la MFT pour résolution complète des chemins
- Corrélation avec d'autres artefacts (Prefetch, Amcache)
- Mode "surveillance continue" pour monitoring temps réel
- Support multi-volumes simultané

### Long terme
- Intégration avec une base de données pour journaux volumineux
- Visualisation graphique de la timeline
- Export de rapports forensiques HTML
- API REST pour intégration dans des SIEM


## Références techniques

### Documentation Microsoft
- [USN Journal](https://docs.microsoft.com/en-us/windows/win32/fileio/change-journals)
- [FSCTL_READ_USN_JOURNAL](https://docs.microsoft.com/en-us/windows/win32/api/winioctl/ni-winioctl-fsctl_read_usn_journal)
- [USN_RECORD structure](https://docs.microsoft.com/en-us/windows/win32/api/winioctl/ns-winioctl-usn_record_v2)

### Articles forensiques
- SANS DFIR : "NTFS Journal Forensics"
- Digital Forensics Magazine : "USN Journal Analysis"
- Forensic Focus : "Timeline Analysis with USN Journal"


## 🔒 Sécurité et confidentialité

### Protection des données
- **Aucune transmission** : Toutes les données restent locales
- **Pas de persistance** : Aucune donnée n'est stockée sans action de l'utilisateur
- **Export sécurisé** : Les exports sont créés à l'emplacement choisi par l'utilisateur

### Recommandations
- Exécuter uniquement sur des systèmes autorisés
- Respecter les lois sur la protection des données
- Documenter toute utilisation dans un cadre légal
- Conserver les exports dans des zones sécurisées


## 🔧 Dépannage

### Erreur "Impossible d'ouvrir le volume"
**Cause** : Manque de privilèges administrateur
**Solution** : Clic droit > Exécuter en tant qu'administrateur

### Erreur "FSCTL_QUERY_USN_JOURNAL échoué"
**Cause** : Le journal USN n'est pas activé ou le volume n'est pas NTFS
**Solution** : Vérifier que le volume est NTFS et que le journal est activé

### Performances lentes
**Cause** : Journal très volumineux
**Solution** : Attendre la fin ou augmenter la limite de 100k entrées

### Aucune entrée affichée
**Cause** : Journal vide ou récemment réinitialisé
**Solution** : Vérifier sur un volume avec plus d'activité


## 🤝 Licence et contributions

### Licence MIT
```
Copyright (c) 2025 Ayi NEDJIMI

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

[Texte complet de la licence MIT]
```

### Contributions
Les contributions sont bienvenues :
- Rapports de bugs
- Suggestions de fonctionnalités
- Pull requests
- Documentation

**Contact** : Ayi NEDJIMI


## 🔗 Support et ressources

### Documentation
- README.md (ce fichier)
- Commentaires inline dans le code source
- Exemples de workflows forensiques

### Outils complémentaires
- **MFTExplorer** : Pour analyser la Master File Table
- **Prefetch Analyzer** : Pour corréler avec les exécutions
- **Amcache Forensics** : Pour identifier les binaires exécutés
- **USBForensics** : Pour les investigations liées aux périphériques USB

- --

**NTFSJournalParser** - Outil forensique professionnel pour l'analyse du journal USN NTFS
Développé par **Ayi NEDJIMI** - 2025


- --

<div align="center">

**⭐ Si ce projet vous plaît, n'oubliez pas de lui donner une étoile ! ⭐**

</div>

- --

<div align="center">

**⭐ Si ce projet vous plaît, n'oubliez pas de lui donner une étoile ! ⭐**

</div>

- --

<div align="center">

**⭐ Si ce projet vous plaît, n'oubliez pas de lui donner une étoile ! ⭐**

</div>

- --

<div align="center">

**⭐ Si ce projet vous plaît, n'oubliez pas de lui donner une étoile ! ⭐**

</div>

---

<div align="center">

**⭐ Si ce projet vous plaît, n'oubliez pas de lui donner une étoile ! ⭐**

</div>