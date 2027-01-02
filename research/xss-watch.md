# XSS Watch

Journal de veille pour les techniques et vecteurs XSS utiles à un corpus de tests de sécurité autorisés.

## Règles de collecte

- Ne conserver que les nouveautés significatives et publiquement sourcées.
- Décrire les techniques de manière non destructive ; pas d'exfiltration, de vol de session ni de contournement offensif automatisé.
- Privilégier les cas reproductibles comme tests de régression : contexte, pipeline de parsing/sanitisation, moteur navigateur, version affectée et correctif.
- Dédupliquer par CVE/GHSA ou, à défaut, par famille technique + source primaire.
- Statuts : `nouveau`, `à intégrer`, `intégré`, `archivé`.

## Schéma d'une entrée

```yaml
date_publication: YYYY-MM-DD
date_veille: YYYY-MM-DD
famille: mxss | dom-xss | stored-xss | svg | sanitizer | parser-differential | autre
contexte: description courte
produit: nom/version si applicable
navigateurs: []
identifiants: []
statut: nouveau
source: URL
```

---

## 2027-01-01 — JmalCloud et Cloud Commander : isolation des documents hébergés

- **Famille :** `stored-xss`, `defensive-validation`
- **Contexte :** restitution de documents hébergés par une interface de gestion de fichiers.
- **Produit :** jmal-cloud-server avant 2.16.11 (correctif 2.16.11) ; Cloud Commander avant 19.25.3 (version corrective déclarée 19.25.3).
- **Navigateurs :** non précisés.
- **Identifiants :** CVE-2026-163926 ; GHSA-5pv5-pv6g-f82x ; CVE-2026-163938 ; CWE-79.
- **Plateforme / source d'origine :** avis mainteneur JmalCloud et publications CVE VulnCheck du 1er janvier 2027 ; divulgation Cloud Commander datée du 11 décembre 2026 par le CNA.
- **Description non destructive :** garanties insuffisantes d'isolation des documents hébergés vis-à-vis de l'interface applicative.
- **Intérêt corpus :** contrôle de régression sur des documents synthétiques inertes, vérifiant la cohérence des politiques de restitution et la séparation des origines de confiance. Deux produits regroupés pour éviter la duplication du scénario défensif. Aucun test exécuté.
- **Statut :** `à intégrer`
- **Sources :** https://github.com/jamebal/jmal-cloud-server/security/advisories/GHSA-5pv5-pv6g-f82x ; https://osv.dev/vulnerability/CVE-2026-163926 ; https://github.com/coderaiser/cloudcmd/releases/tag/v19.25.3 ; https://app.opencve.io/cve/CVE-2026-163938

## 2027-01-01 — Maigret : intégrité du rendu des paramètres persistants

- **Famille :** `stored-xss`, `defensive-validation`
- **Contexte :** affichage des paramètres enregistrés dans l'interface web.
- **Produit :** Maigret, versions antérieures à 0.6.8 ; correctif 0.6.8.
- **Navigateurs :** non précisés.
- **Identifiants :** CVE-2026-163750 ; GHSA-4p67-cm7c-6qhj ; CWE-79.
- **Plateforme / source d'origine :** VulnCheck (CNA), publication CVE du 1er janvier 2027 ; notes mainteneur du 31 décembre 2026.
- **Description non destructive :** séparation insuffisante entre données persistantes et présentation HTML ; le correctif impose un rendu textuel.
- **Intérêt corpus :** contrôle de régression avec des valeurs synthétiques inertes, vérifiant leur restitution textuelle après enregistrement et rechargement, ainsi que l'intégrité structurelle de l'interface. Aucun test exécuté.
- **Statut :** `à intégrer`
- **Sources :** https://github.com/soxoj/maigret/releases/tag/v0.6.8 ; https://nvd.nist.gov/vuln/detail/CVE-2026-163750 ; https://github.com/advisories/GHSA-4p67-cm7c-6qhj

## 2026-10-25 — Masterminds HTML5-PHP : intégrité de la sérialisation et du décodage

- **Famille :** `contextual-escaping`, `defensive-validation`
- **Contexte :** traitement et restitution de documents HTML non fiables.
- **Produit :** masterminds/html5 jusqu'à 2.11.0 inclus ; correctif 2.12.0.
- **Navigateurs :** non précisés.
- **Identifiants :** GHSA-pj59-fvjc-74pp ; CVE-2026-144958 et CVE-2026-144959.
- **Plateforme / source d'origine :** avis mainteneur GitHub du 25 octobre 2026, signalement de Zachariah Mithani (AploSec) ; fiches CVE publiées le 4 décembre 2026.
- **Description non destructive :** défauts de préservation des données textuelles et des garanties d'encodage lors du traitement HTML.
- **Intérêt corpus :** contrôles de régression sur des documents synthétiques inertes, vérifiant la stabilité structurelle et la conformité de l'encodage Unicode. Aucun test exécuté.
- **Statut :** `à intégrer`
- **Sources :** https://github.com/Masterminds/html5-php/security/advisories/GHSA-pj59-fvjc-74pp ; https://www.tenable.com/cve/CVE-2026-144958 ; https://www.tenable.com/cve/CVE-2026-144959

## 2026-12-29 — Velociraptor : neutralité du rendu des journaux

- **Famille :** `stored-xss`, `contextual-escaping`, `defensive-validation`
- **Contexte :** affichage web des journaux de diagnostic.
- **Produit :** Rapid7 Velociraptor, versions antérieures à 0.77.6 ; correctif 0.77.6.
- **Navigateurs :** non précisés.
- **Identifiants :** CVE-2026-156984 ; CWE-79, CWE-117.
- **Plateforme / source d'origine :** Rapid7 (CNA), 29 décembre 2026 ; CVSS 3.1 : 9,6.
- **Description non destructive :** neutralisation insuffisante des données journalisées lors de leur affichage HTML.
- **Intérêt corpus :** vérifier avec des journaux synthétiques inertes que les données restent textuelles et que la structure de la vue demeure inchangée. Aucun test exécuté.
- **Statut :** `à intégrer`
- **Sources :** https://www.cve.org/CVERecord?id=CVE-2026-156984 ; https://www.rapid7.com/db/vulnerabilities/cve-2026-156984/ ; https://nvd.nist.gov/vuln/detail/cve-2026-156984



## 2026-12-06 — Microsoft Exchange OWA : isolation du rendu des messages

- **Famille :** `defensive-validation`, `contextual-escaping`
- **Contexte :** rendu des messages dans Outlook sur le web et couverture des protections du navigateur.
- **Produit :** Exchange Server Subscription Edition ; Exchange 2016 et 2019 également signalés affectés et hors support. Mesure d'urgence, correctif permanent non confirmé dans l'avis consulté.
- **Navigateurs :** Internet Explorer et Edge en mode IE non couverts par la mesure CSP selon Microsoft.
- **Identifiants :** CVE-2026-145693.
- **Plateforme / source d'origine :** Microsoft MSRC, 6 décembre 2026 ; Gregory Lesnewich (Proofpoint) ; CVSS 3.1 : 9,3.
- **Description non destructive :** neutralisation insuffisante du contenu des messages dans le rendu web ; protection temporaire dépendante du navigateur.
- **Intérêt corpus :** vérifier en environnement isolé, avec messages fictifs inertes, la séparation entre contenu et interface ainsi que la couverture des politiques de sécurité. Aucun test exécuté.
- **Statut :** `à intégrer`
- **Sources :** https://msrc.microsoft.com/update-guide/en-US/advisory/CVE-2026-145693 ; https://www.caloes.ca.gov/wp-content/uploads/CSIC_Cyber_Advisory_Zero-Day-XSS-Vulnerability-Found-within-Microsoft-Exchange-OWA.pdf



## 2026-12-19 — JupyterLab / Notebook : intégrité du rendu des traductions

- **Famille :** `dom-xss`, `contextual-escaping`, `defensive-validation`
- **Contexte :** textes localisés des panneaux d'aide et d'erreur.
- **Produit :** JupyterLab 3.0.0 à avant 4.6.7 ; Notebook 7.0.0 à avant 7.6.6 ; préversions 4.7.0 et 7.7.0 corrigées à rc0 selon le CNA.
- **Navigateurs :** non précisés.
- **Identifiants :** CVE-2026-156094 / GHSA-w3jj-j4c7-fxhj (référencé par le CNA) ; EUVD-2026-161748.
- **Plateforme / source d'origine :** VulnCheck (CNA), 19 décembre 2026 ; CVSS 4.0 : 8,5.
- **Description non destructive :** séparation insuffisante entre textes localisés et balisage de l'interface.
- **Intérêt corpus :** vérifier sur une version corrigée que des traductions fictives inertes restent textuelles et que la structure de l'interface demeure inchangée. Aucun test exécuté.
- **Statut :** `à intégrer`
- **Sources :** https://www.cve.org/CVERecord?id=CVE-2026-156094 ; https://nvd.nist.gov/vuln/detail/cve-2026-156094 ; https://euvd.enisa.europa.eu/vulnerability/EUVD-2026-161748


## 2026-12-31 — SiYuan : intégrité du rendu des notifications

- **Famille :** `stored-xss`, `contextual-escaping`, `defensive-validation`
- **Contexte :** notifications du client associées aux documents.
- **Produit :** SiYuan jusqu'à 3.9.1 inclus ; correctif annoncé 3.9.2, disponibilité non vérifiée.
- **Navigateurs :** non précisés.
- **Identifiants :** CVE-2026-163656 / GHSA-x92g-4j69-jgmv.
- **Plateforme / source d'origine :** avis mainteneur GitHub du 31 décembre 2026, carfeii ; CVE attribuée par VulnCheck selon les index publics.
- **Description non destructive :** séparation insuffisante entre données textuelles et balisage des notifications.
- **Intérêt corpus :** vérifier avec des sentinelles inertes la neutralité du rendu des notifications et la cohérence des protections locales et distantes.
- **Statut :** `à intégrer`
- **Sources :** https://github.com/siyuan-note/siyuan/security/advisories/GHSA-x92g-4j69-jgmv ; https://cvedato.com/cve/CVE-2026-163656

## 2026-12-31 — SiYuan : séparation des documents importés et des blocs actifs

- **Famille :** `stored-xss`, `defensive-validation`
- **Contexte :** import et rendu de documents.
- **Produit :** SiYuan jusqu'à 3.9.1 inclus ; correctif annoncé 3.9.2, disponibilité non vérifiée.
- **Navigateurs :** non précisés.
- **Identifiants :** CVE-2026-163657 / GHSA-c9wf-6mrm-5j7p.
- **Plateforme / source d'origine :** avis mainteneur GitHub du 31 décembre 2026, carfeii ; CVE attribuée par VulnCheck selon les index publics.
- **Description non destructive :** distinction insuffisante entre contenu importé et composants actifs de l'éditeur.
- **Intérêt corpus :** vérifier avec des documents inertes que l'import préserve la séparation entre données et composants privilégiés et ne confère pas de capacités actives inattendues.
- **Statut :** `à intégrer`
- **Sources :** https://github.com/siyuan-note/siyuan/security/advisories/GHSA-c9wf-6mrm-5j7p ; https://cvedato.com/cve/CVE-2026-163657

## 2026-12-28 — OpenWrt LuCI : neutralité des métadonnées réseau dans les infobulles

- **Famille :** `stored-xss`, `contextual-escaping`, `defensive-validation`
- **Contexte :** affichage des métadonnées DHCP dans les vues du pare-feu.
- **Produit :** LuCI luci-app-firewall jusqu'à 25.12.7 inclus ; correctif référencé par le CNA, version publiée non confirmée.
- **Navigateurs :** non précisés.
- **Identifiants :** CVE-2026-160829 / EUVD-2026-168786.
- **Plateforme / source d'origine :** VulnCheck (CNA), 28 décembre 2026 ; Zachariah Mithani (AploSec), Shelly Jiang.
- **Description non destructive :** défaut de neutralisation des métadonnées réseau lors du rendu des infobulles.
- **Intérêt corpus :** vérifier avec des sentinelles textuelles inertes que les métadonnées restent du texte dans toutes les vues et que le rendu ne modifie pas la structure du document.
- **Statut :** `à intégrer`
- **Sources :** https://www.cve.org/CVERecord?id=CVE-2026-160829 ; https://www.vulncheck.com/advisories/luci-luci-app-firewall-through-25.12.7-stored-xss-via-dhcp-host-name-tooltip ; https://www.tenable.com/cve/CVE-2026-160829

## 2026-12-09 — LibreNMS : cohérence de l'échappement des vues de supervision

- **Famille :** `stored-xss`, `contextual-escaping`, `defensive-validation`
- **Contexte :** affichage des métadonnées de supervision réseau.
- **Produit :** LibreNMS antérieur à 26.11.0 ; correctif 26.11.0.
- **Navigateurs :** non précisés.
- **Identifiants :** CVE-2026-161964 / GHSA-c6fm-453r-fqww.
- **Plateforme / source d'origine :** avis mainteneur GitHub du 9 décembre 2026 ; Ranilo John Delos Angeles ; CVE publiée le 29 décembre.
- **Description non destructive :** garanties d'encodage incohérentes entre les vues de détail et de liste.
- **Intérêt corpus :** vérifier avec des données textuelles inertes que toutes les représentations d'une même métadonnée conservent les garanties d'échappement.
- **Statut :** `à intégrer`
- **Sources :** https://github.com/advisories/GHSA-c6fm-453r-fqww ; https://www.cve.org/CVERecord?id=CVE-2026-161964 ; https://advisories.gitlab.com/composer/librenms/librenms/CVE-2026-161964/

## 2026-12-16 — Baserow : intégrité du rendu Markdown

- **Famille :** `stored-xss`, `contextual-escaping`, `defensive-validation`
- **Contexte :** rendu des éléments textuels Markdown dans Application Builder.
- **Produit :** Baserow 2.2.2 ; correctif 2.4.0 selon Fluid Attacks.
- **Navigateurs :** non précisés.
- **Identifiants :** CVE-2026-14473 / GHSA-5929-pjv6-jq7r.
- **Plateforme / source d'origine :** Fluid Attacks (CNA), Oscar Naveda et AI SAST Scanner ; divulgation le 16 décembre 2026.
- **Description non destructive :** échappement insuffisant dans une transformation Markdown personnalisée ; le correctif rétablit l'encodage HTML du contenu textuel.
- **Intérêt corpus :** vérifier avec des sentinelles inertes que le texte reste du texte après transformation Markdown et que la mise en forme légitime est conservée.
- **Statut :** `à intégrer`
- **Sources :** https://fluidattacks.com/advisories/thriller ; https://www.cve.org/cverecord?id=CVE-2026-14473 ; https://nvd.nist.gov/vuln/detail/cve-2026-14473

## 2026-12-04 — JupyterLab : validité de la confiance accordée au contenu HTML

- **Famille :** `defensive-validation`, `dom-xss`
- **Contexte :** gestion du consentement dans une visionneuse HTML.
- **Produit :** JupyterLab et @jupyterlab/htmlviewer 4.5.0 à 4.6.6, préversions 4.7.0-alpha.0 à beta.3 ; correctifs 4.6.7 et 4.7.0rc0. Notebook 7.5.0 à 7.6.5 et préversions 7.7.0a0 à b3 ; correctifs 7.6.6 et 7.7.0rc0.
- **Navigateurs :** non précisés.
- **Identifiants :** CVE-2026-156107 / GHSA-mrp8-89fh-4g5j / GHSA-fq7v-549w-4376.
- **Plateforme / source d'origine :** avis mainteneur JupyterLab du 4 décembre ; Anthropic OSS Scanner et rexpository ; CVE publiée le 19 décembre par VulnCheck.
- **Description non destructive :** décision de confiance insuffisamment liée à l'intégrité du contenu examiné. Le correctif révoque la confiance lorsque le contenu change.
- **Intérêt corpus :** vérifier avec deux documents textuels inertes que le consentement est invalidé après modification du contenu et que l'isolation reste active en l'absence de nouveau consentement.
- **Statut :** `à intégrer`
- **Sources :** https://github.com/jupyterlab/jupyterlab/security/advisories/GHSA-mrp8-89fh-4g5j ; https://www.cve.org/CVERecord?id=2026-156107 ; https://nvd.nist.gov/vuln/detail/CVE-2026-156107

## 2026-12-16 — MediaWiki : échappement du rendu de coloration syntaxique

- **Famille :** `stored-xss`, `contextual-escaping`, `defensive-validation`
- **Contexte :** restitution HTML issue d'une dépendance de coloration syntaxique.
- **Produit :** MediaWiki SyntaxHighlight_GeSHi : branches 1.43, 1.45, 1.46 et 1.47 ; correctifs respectifs 1.43.14, 1.45.9, 1.46.5 et 1.47.1.
- **Navigateurs :** non précisés.
- **Identifiants :** CVE-2026-151341.
- **Plateforme / source d'origine :** Wikimedia Foundation (CNA), chercheur Klaas van Schelven (Bugsink).
- **Description non destructive :** défaut d'échappement dans la génération HTML par une dépendance tierce ; publication du 16 décembre, réindexée le 29 décembre.
- **Intérêt corpus :** vérifier avec des sentinelles inertes que les métadonnées de coloration restent des données et que les frontières des attributs HTML sont préservées.
- **Statut :** `à intégrer`
- **Sources :** https://www.cve.org/CVERecord?id=2026-151341 ; https://www.bugsink.com/blog/xss-on-wikipedia/ ; https://security-tracker.debian.org/tracker/CVE-2026-151341

## 2026-12-30 — HTML Minifier : intégrité des transformations

Avis publiés le 22 décembre, CVE datées du 29 décembre et fiches GitHub actualisées le 30 décembre. Les variantes html-minifier-next et html-minifier-terser sont également signalées sans correctif dans les fiches consultées.

### 2026-12-22 — Cohérence du parsing HTML

- **Famille :** `parser-differential`, `defensive-validation`
- **Contexte :** transformation HTML avant restitution navigateur.
- **Produit :** html-minifier jusqu’à 5.6.0 ; correctif 5.6.1.
- **Navigateurs :** versions et moteurs non précisés.
- **Identifiants :** CVE-2026-162107 / GHSA-8qm5-hj8f-2jcg.
- **Plateforme / source d'origine :** mainteneur j9t, GitHub Security Advisories.
- **Description non destructive :** défaut de conservation des garanties de sécurité lors de la minification (cohérence du parsing html).
- **Intérêt corpus :** Vérifier la stabilité structurelle du DOM avant et après minification. Utiliser uniquement des données inertes.
- **Statut :** `à intégrer`
- **Sources :** https://github.com/advisories/GHSA-8qm5-hj8f-2jcg ; https://www.tenable.com/cve/CVE-2026-162107

### 2026-12-22 — Préservation des zones textuelles

- **Famille :** `parser-differential`, `defensive-validation`
- **Contexte :** transformation HTML avant restitution navigateur.
- **Produit :** html-minifier jusqu’à 5.6.0 ; correctif 5.6.1.
- **Navigateurs :** versions et moteurs non précisés.
- **Identifiants :** CVE-2026-162109 / GHSA-rhj3-8v7v-9x9v.
- **Plateforme / source d'origine :** mainteneur j9t, GitHub Security Advisories.
- **Description non destructive :** défaut de conservation des garanties de sécurité lors de la minification (préservation des zones textuelles).
- **Intérêt corpus :** Vérifier que les zones textuelles conservent leur caractère inerte. Utiliser uniquement des données inertes.
- **Statut :** `à intégrer`
- **Sources :** https://github.com/advisories/GHSA-rhj3-8v7v-9x9v ; https://www.tenable.com/cve/CVE-2026-162109

### 2026-12-22 — Isolation des modèles intégrés

- **Famille :** `contextual-escaping`, `defensive-validation`
- **Contexte :** transformation HTML avant restitution navigateur.
- **Produit :** html-minifier 1.5.0 à 5.5.3 ; correctif 5.6.0.
- **Navigateurs :** versions et moteurs non précisés.
- **Identifiants :** CVE-2026-162111 / GHSA-w94h-pxwq-2r67.
- **Plateforme / source d'origine :** mainteneur j9t, GitHub Security Advisories.
- **Description non destructive :** défaut de conservation des garanties de sécurité lors de la minification (isolation des modèles intégrés).
- **Intérêt corpus :** Vérifier la préservation des frontières des modèles lors des transformations. Utiliser uniquement des données inertes.
- **Statut :** `à intégrer`
- **Sources :** https://github.com/advisories/GHSA-w94h-pxwq-2r67 ; https://www.tenable.com/cve/CVE-2026-162111

### 2026-12-22 — Intégrité des URL

- **Famille :** `defensive-validation`, `defensive-validation`
- **Contexte :** transformation HTML avant restitution navigateur.
- **Produit :** html-minifier 0.6.7 à 5.5.3 ; correctif 5.6.0.
- **Navigateurs :** versions et moteurs non précisés.
- **Identifiants :** CVE-2026-162112 / GHSA-64vc-xmc6-68xc.
- **Plateforme / source d'origine :** mainteneur j9t, GitHub Security Advisories.
- **Description non destructive :** défaut de conservation des garanties de sécurité lors de la minification (intégrité des url).
- **Intérêt corpus :** Vérifier que les URL légitimes conservent leur origine et leur schéma après optimisation. Utiliser uniquement des données inertes.
- **Statut :** `à intégrer`
- **Sources :** https://github.com/advisories/GHSA-64vc-xmc6-68xc ; https://www.tenable.com/cve/CVE-2026-162112

---

## 2026-12-29 — Koillection : sécurité du rendu des légendes

### 2026-12-29 — publication CVE

- **Famille :** `stored-xss`, `contextual-escaping`, `defensive-validation`
- **Contexte :** affichage des légendes de galeries sur les pages partagées.
- **Produit :** Koillection avant 1.9.0 ; correctif 1.9.0.
- **Navigateurs :** non précisés.
- **Identifiants :** CVE-2026-161408 ; GHSA-m57v-9892-mx97 ; GHSA-563x-8r63-gmfm (fiche indexée).
- **Plateforme / source d'origine :** MITRE (CNA), registre CVE ; avis du mainteneur référencé par OSV.
- **Description non destructive :** défaut de conservation des garanties d'échappement lors du rendu secondaire des légendes de galerie.
- **Intérêt corpus :** vérifier avec des chaînes inertes que les légendes restent du texte lors du rendu initial et secondaire, et que les caractères réservés sont affichés correctement.
- **Statut :** `à intégrer`
- **Sources :** https://osv.dev/vulnerability/CVE-2026-161408 ; https://github.com/advisories/GHSA-563x-8r63-gmfm ; https://www.tenable.com/cve/CVE-2026-161408

---

## 2026-12-29 — lxml-html-clean : cohérence du filtrage HTML

### 2026-11-26 — lxml-html-clean (rattrapage ; CVE publiées le 2 décembre)

- **Famille :** `sanitizer`, `defensive-validation`, `parser-differential`
- **Contexte :** nettoyage HTML et restitution dans un navigateur.
- **Produit :** lxml-html-clean jusqu'à 0.4.6 inclus ; correctif 0.4.7.
- **Navigateurs :** versions et moteurs non précisés.
- **Identifiants :** CVE-2026-141555 / GHSA-vfhw-gfwp-vxfj ; CVE-2026-141556 / GHSA-5gvf-7wqf-r4cv.
- **Plateforme / source d'origine :** mainteneur fedora-python, GitHub Security Advisories.
- **Description non destructive :** deux défauts distincts de conservation des garanties de filtrage, concernant les commentaires HTML et la couverture de validation des attributs.
- **Intérêt corpus :** vérifier avec des fragments inertes la stabilité structurelle du rendu et la conformité des attributs à une politique explicite. Le mainteneur déconseille cette bibliothèque pour les environnements sensibles.
- **Statut :** `à intégrer`
- **Sources :** https://github.com/advisories/GHSA-vfhw-gfwp-vxfj ; https://github.com/advisories/GHSA-5gvf-7wqf-r4cv ; https://ubuntu.com/security/CVE-2026-141555 ; https://ubuntu.com/security/CVE-2026-141556 ; https://github.com/fedora-python/lxml_html_clean

---

## 2026-12-29 — Outstatic : isolation du rendu des médias

### 2026-12-22 — Outstatic (rattrapage)

- **Famille :** `defensive-validation`, `svg`
- **Contexte :** restitution HTTP de fichiers médias distants dans un CMS.
- **Produit :** Outstatic, de 1.5.0-canary.0 inclus à 2.2.6 exclu ; correctif 2.2.6.
- **Navigateurs :** non précisés.
- **Identifiants :** CVE-2026-158278 ; GHSA-m5mx-r6vf-843p.
- **Plateforme / source d'origine :** VulnCheck (CNA), registre CVE du 22 décembre 2026.
- **Description non destructive :** garanties insuffisantes de typage HTTP et de politique de sécurité lors de la restitution des médias.
- **Intérêt corpus :** vérifier avec des fichiers fictifs inertes que les réponses respectent les types de contenu autorisés et les politiques d'isolation attendues.
- **Statut :** `à intégrer`
- **Sources :** https://www.cve.org/CVERecord?id=CVE-2026-158278 ; https://www.tenable.com/cve/CVE-2026-158278 ; https://patchstack.com/database/npm/npm/outstatic/vulnerability/npm-cross-site-scripting-in-the-media-route-can-expose-an-editor-s-github-token

---

## 2026-12-29 — Redactor JS : validation du contenu éditorial

### 2026-12-23 — Redactor JS (rattrapage)

- **Famille :** `sanitizer`, `defensive-validation`
- **Contexte :** rendu de contenu dans un éditeur WYSIWYG.
- **Produit :** Redactor JS 4 et versions antérieures selon le CNA ; correctif non confirmé.
- **Navigateurs :** non précisés.
- **Identifiants :** CVE-2026-153512.
- **Plateforme / source d'origine :** MITRE (CNA), publication du 23 décembre 2026.
- **Description non destructive :** garanties insuffisantes de sanitisation du contenu éditorial.
- **Intérêt corpus :** vérifier avec des documents fictifs inertes que le rendu respecte la politique de contenu autorisé et conserve la mise en forme légitime.
- **Statut :** `à intégrer`
- **Sources :** https://www.cve.org/CVERecord?id=CVE-2026-153512 ; https://radar.cloudflare.com/zero-wire/cves/CVE-2026-153512

---

## 2026-12-28 — Zimbra : rendu sécurisé des métadonnées de messagerie

### 2026-12-02 — Rapid7, Zimbra Collaboration Suite (rattrapage)

- **Famille :** `stored-xss`, `contextual-escaping`, `defensive-validation`
- **Contexte :** affichage des données de calendrier et des invitations de partage dans les clients web Classic et Modern.
- **Produit :** Zimbra Collaboration Suite ; cas évalués sur 10.1.20, et CVE-2026-93648 également sur 10.1.21. Correctifs : 10.1.21 pour CVE-2026-93647, CVE-2026-93641 et CVE-2026-93642 ; 10.1.23 pour CVE-2026-93648.
- **Navigateurs :** non précisés.
- **Identifiants :** CVE-2026-93647 ; CVE-2026-93648 ; CVE-2026-93641 ; CVE-2026-93642.
- **Plateforme / source d'origine :** Rapid7, publication technique du 2 décembre, actualisée après le correctif du 17 décembre.
- **Description non destructive :** quatre défauts de rendu de métadonnées de messagerie et de calendrier, répartis entre les deux interfaces web.
- **Intérêt corpus :** vérifier avec des fixtures inertes que les métadonnées restent du texte dans les vues de calendrier et de partage, et que les deux interfaces respectent les mêmes garanties.
- **Statut :** `à intégrer`
- **Sources :** https://www.rapid7.com/blog/post/ve-calendar-forgery-and-stored-xss-in-zimbra-part-2/

---

## 2026-12-28 — Symfony UX Icons : validation des données d’icônes

### 2026-12-16 — Symfony UX Icons (rattrapage)

- **Famille :** `svg`, `sanitizer`, `defensive-validation`
- **Contexte :** validation et restitution des icônes distantes.
- **Produit :** Symfony UX Icons >=2.36.1 et <2.36.5 ; >=3.2.0 et <3.9.1. Correctifs : 2.36.5 et 3.9.1.
- **Navigateurs :** non précisés.
- **Identifiants :** CVE-2026-152731 / GHSA-j8v9-xh93-4qww.
- **Plateforme / source d'origine :** Symfony (CNA), Anthropic OSS Scanner ; correctif Nicolas Grekas.
- **Description non destructive :** divergence entre validation des données d’icônes et restitution finale ; le correctif renforce le rejet des entrées invalides. Le mainteneur recommande également de purger le cache des icônes après mise à niveau.
- **Intérêt corpus :** vérifier avec des fixtures inertes que les données invalides sont rejetées intégralement et que les garanties de validation persistent après renouvellement du cache.
- **Statut :** `à intégrer`
- **Sources :** https://www.cve.org/CVERecord?id=2026-152731 ; https://symfony.com/cve-2026-152731 ; https://github.com/advisories/GHSA-j8v9-xh93-4qww

---

## 2026-12-27 — Gravitee et Sdcb Chats : garanties de rendu

### 2026-12-23 — Gravitee API Management

- **Famille :** `stored-xss`, `sanitizer`, `defensive-validation`
- **Contexte :** rendu des descriptions dans le portail historique.
- **Produit :** Gravitee API Management ; versions affectées jusqu'à 4.9.42 et branches 4.10 à 4.14 avant respectivement 4.10.48, 4.11.45, 4.12.39, 4.13.18, 4.14.7.
- **Navigateurs :** non précisés.
- **Identifiants :** CVE-2026-158883 / GHSA-h5qj-6j4p-p8f9.
- **Plateforme / source d'origine :** VulnCheck (CNA), William Pierson.
- **Description non destructive :** incohérence entre filtrage et rendu final des descriptions ; CVSS 4.0 de 9,3 selon le CNA.
- **Intérêt corpus :** vérifier avec des chaînes inertes que les descriptions restent du texte après toutes les transformations.
- **Statut :** `à intégrer`
- **Sources :** https://www.cve.org/CVERecord?id=CVE-2026-158883 ; https://github.com/advisories/GHSA-h5qj-6j4p-p8f9 ; https://github.com/gravitee-io/gravitee-api-management/releases/tag/4.12.39

### 2026-12-26 — Sdcb Chats (publication CVE ; divulgation le 25 décembre selon le CNA)

- **Famille :** `stored-xss`, `defensive-validation`
- **Contexte :** restitution des fichiers téléversés.
- **Produit :** Sdcb Chats avant 1.17.1.811 ; correctif 1.17.1.811.
- **Navigateurs :** non précisés.
- **Identifiants :** CVE-2026-160393.
- **Plateforme / source d'origine :** VulnCheck (CNA), Zachariah Mithani.
- **Description non destructive :** garanties insuffisantes concernant le type de contenu et l'isolation des fichiers servis ; CVSS 4.0 de 8,5 selon le CNA.
- **Intérêt corpus :** contrôler les en-têtes de réponse et l'isolation des fichiers de test inertes.
- **Statut :** `à intégrer`
- **Sources :** https://app.opencve.io/cve/CVE-2026-160393 ; https://www.tenable.com/cve/CVE-2026-160393 ; https://github.com/sdcb/chats/releases/tag/1.17.1.811

---

## 2026-12-27 — OWASP Java HTML Sanitizer : validation des styles

### 2026-12-26 — cohérence des politiques CSS

- **Famille :** `sanitizer`, `defensive-validation`
- **Contexte :** validation des styles dans les politiques de filtrage HTML personnalisées.
- **Produit :** OWASP Java HTML Sanitizer ; mise à niveau recommandée vers 20261226.1 ou ultérieure ; plage exacte non confirmée.
- **Navigateurs :** non précisés.
- **Identifiants :** GHSA-5595-6v3p-453q.
- **Plateforme / source d'origine :** documentation officielle du mainteneur.
- **Description non destructive :** certaines configurations de politique ne garantissent pas la validation CSS attendue ; sévérité modérée selon le mainteneur.
- **Intérêt corpus :** vérifier avec des déclarations CSS inertes que les règles de validation configurées sont effectivement appliquées et que les styles hors politique sont rejetés.
- **Statut :** `à intégrer`
- **Sources :** https://github.com/OWASP/java-html-sanitizer/blob/main/docs/vulnerabilities.md

---

## 2026-12-27 — OWASP Java HTML Sanitizer : intégrité des frontières de rendu

### 2026-12-26 — isolation du contenu suivant un formulaire

- **Famille :** `sanitizer`, `defensive-validation`
- **Contexte :** isolation du fragment HTML filtré dans le document hôte.
- **Produit :** OWASP Java HTML Sanitizer ; mise à niveau recommandée vers 20261226.1 ou ultérieure ; plage exacte non confirmée.
- **Navigateurs :** non précisés.
- **Identifiants :** GHSA-hfjw-hcgj-385x.
- **Plateforme / source d'origine :** documentation officielle du mainteneur.
- **Description non destructive :** la frontière du fragment filtré peut ne pas être respectée par certaines politiques de rendu.
- **Intérêt corpus :** vérifier avec des éléments inertes que le contenu hôte suivant le fragment conserve son appartenance structurelle.
- **Statut :** `à intégrer`
- **Sources :** https://github.com/OWASP/java-html-sanitizer/blob/main/docs/vulnerabilities.md

### 2026-12-26 — isolation du contenu suivant un lien

- **Famille :** `sanitizer`, `defensive-validation`
- **Contexte :** intégrité structurelle du document après insertion de HTML filtré.
- **Produit :** OWASP Java HTML Sanitizer ; plage affectée et version corrective non confirmées dans l'extrait consulté.
- **Navigateurs :** non précisés.
- **Identifiants :** GHSA-fxg9-3c4x-hx6v.
- **Plateforme / source d'origine :** documentation officielle du mainteneur.
- **Description non destructive :** certaines politiques ne garantissent pas l'isolation du contenu suivant un fragment contenant un lien.
- **Intérêt corpus :** vérifier que les éléments sentinelles inertes du document hôte restent indépendants du fragment filtré.
- **Statut :** `à intégrer`
- **Sources :** https://github.com/OWASP/java-html-sanitizer/blob/main/docs/vulnerabilities.md

---

## 2026-12-27 — OWASP Java HTML Sanitizer

### 2026-12-27 — cohérence du prétraitement

- **Famille :** `sanitizer`, `defensive-validation`
- **Contexte :** application des politiques de filtrage HTML.
- **Produit :** OWASP Java HTML Sanitizer ; mise à niveau recommandée vers 20261227.1 ou ultérieure ; plage exacte non confirmée.
- **Navigateurs :** non précisés.
- **Identifiants :** GHSA-28jq-q57x-2h3r.
- **Plateforme / source d'origine :** documentation officielle OWASP Java HTML Sanitizer.
- **Description non destructive :** application incomplète du prétraitement de sécurité.
- **Intérêt corpus :** vérifier sur la version corrigée que les étapes de validation configurées sont effectivement exécutées, avec des données inertes.
- **Statut :** `à intégrer`
- **Sources :** https://github.com/OWASP/java-html-sanitizer/blob/main/docs/vulnerabilities.md

### 2026-12-26 — intégrité de la sérialisation CSS

- **Famille :** `sanitizer`, `contextual-escaping`
- **Contexte :** sérialisation du contenu HTML et CSS.
- **Produit :** OWASP Java HTML Sanitizer ; mise à niveau recommandée vers 20261226.1 ou ultérieure ; plage exacte non confirmée.
- **Navigateurs :** non précisés.
- **Identifiants :** GHSA-w86w-3vj4-3qcv.
- **Plateforme / source d'origine :** documentation officielle OWASP Java HTML Sanitizer.
- **Description non destructive :** défaut de conservation des garanties de sécurité lors du rendu.
- **Intérêt corpus :** vérifier la conformité du document final à la politique de filtrage avec des données inertes.
- **Statut :** `à intégrer`
- **Sources :** https://github.com/OWASP/java-html-sanitizer/blob/main/docs/vulnerabilities.md

---

## 2026-12-27 — avis de rendu Markdown et aperçu de courriel

### 2026-12-26 — markdown-to-jsx — cohérence du rendu des composants

- **Famille :** `defensive-validation`, `contextual-escaping`
- **Contexte :** conversion Markdown en composants d'interface.
- **Produit :** markdown-to-jsx >= 3.1.0 et < 9.10.6 ; corrigé en 9.10.6.
- **Navigateurs :** non précisés.
- **Identifiants :** CVE-2026-160210.
- **Plateforme / source d'origine :** VulnCheck (CNA), 26 décembre 2026.
- **Description non destructive :** incohérence de validation des propriétés lors du rendu des composants.
- **Intérêt corpus :** sur la version corrigée, vérifier que les propriétés de données fictives restent inertes et respectent la politique de rendu. Aucun test exécuté.
- **Statut :** `à intégrer`
- **Sources :** https://osv.dev/vulnerability/CVE-2026-160210 ; https://www.tenable.com/cve/CVE-2026-160210

### 2026-12-26 — smtp4dev — isolation des aperçus de courriel

- **Famille :** `stored-xss`, `defensive-validation`
- **Contexte :** aperçu des pièces de messages.
- **Produit :** smtp4dev < 3.17.0 ; corrigé en 3.17.0.
- **Navigateurs :** non précisés.
- **Identifiants :** CVE-2026-160394.
- **Plateforme / source d'origine :** VulnCheck (CNA), 26 décembre 2026.
- **Description non destructive :** isolation insuffisante des contenus affichés dans les aperçus.
- **Intérêt corpus :** sur la version corrigée, vérifier avec des documents fictifs inertes que les aperçus respectent les politiques d'isolation. Aucun test exécuté.
- **Statut :** `à intégrer`
- **Sources :** https://osv.dev/vulnerability/CVE-2026-160394 ; https://www.tenable.com/cve/CVE-2026-160394

---

## 2026-12-27 — avis EasyDiscuss et Odysseus

### 2026-12-26 — EasyDiscuss — sécurité du rendu des discussions

- **Famille :** `stored-xss`, `defensive-validation`, `contextual-escaping`
- **Contexte :** rendu BBCode et noms de pièces jointes.
- **Produit :** extension Joomla EasyDiscuss 1.0.0 à 5.0.20 ; correctif 5.0.21 selon la description CVE.
- **Navigateurs :** non précisés.
- **Identifiants :** CVE-2026-155701.
- **Plateforme / source d'origine :** CNA Joomla, 26 décembre 2026 ; StackIdeas.
- **Description non destructive :** défauts de validation des ressources et d'échappement des métadonnées de pièces jointes.
- **Intérêt corpus :** sur la version corrigée, vérifier avec des ressources et noms fictifs inertes le respect des politiques de rendu et de provenance. Aucun test exécuté.
- **Statut :** `à intégrer`
- **Sources :** https://www.tenable.com/cve/CVE-2026-155701 ; https://www.openadvisories.org/vuln/CVE-2026-155701 ; référence fournisseur signalée par le CNA (accès direct non obtenu) : https://stackideas.com/blog/easydiscuss-5-0-21-released

### 2026-12-16 — Odysseus — rendu des titres de documents générés par IA

- **Famille :** `stored-xss`, `defensive-validation`, `contextual-escaping`
- **Contexte :** affichage des titres de documents partagés dans les onglets.
- **Produit :** Odysseus <= 1.0.3 ; correctif de développement 1.0.4-dev.s1, correctif stable non confirmé.
- **Navigateurs :** non précisés.
- **Identifiants :** GHSA-fhqp-jwrr-q4p5 / ENDOR-VUL-2026-06061.
- **Plateforme / source d'origine :** GitHub Security Advisories et Endor Labs (Peyton Kennedy), 16 décembre 2026 ; reprise le 24 décembre.
- **Description non destructive :** traitement incohérent des titres générés entre les composants d'affichage.
- **Intérêt corpus :** vérifier sur la version corrigée que les titres fictifs inertes sont traités comme du texte dans toutes les vues, indépendamment de leur origine humaine ou générée. Aucun test exécuté.
- **Statut :** `à intégrer`
- **Sources :** https://github.com/odysseus-dev/odysseus/security/advisories/GHSA-fhqp-jwrr-q4p5?ref=explainx ; https://www.endorlabs.com/learn/bro-your-ai-is-leaking-we-found-two-security-vulnerabilities-in-pewdiepies-odysseus-ai-workspace

---

## 2026-12-26 — avis Symfony complémentaire

### 2026-12-16 — Symfony UX Icons — intégrité du rendu après transformation

- **Famille :** `svg`, `sanitizer`, `defensive-validation`
- **Contexte :** cycle de rendu et de mise à jour des icônes SVG.
- **Produit :** symfony/ux-icons >= 2.36.1 et < 2.36.5 ; >= 3.2.0 et < 3.9.1 ; correctifs 2.36.5 et 3.9.1.
- **Navigateurs :** non précisés.
- **Identifiants :** CVE-2026-152730 / GHSA-xc58-gx8m-36qq.
- **Plateforme / source d'origine :** Symfony, 16 décembre 2026 ; Anthropic OSS Scanner, correctif Nicolas Grekas.
- **Description non destructive :** le correctif renforce la politique de validation des éléments SVG et la cohérence du rendu après mise à jour de la page.
- **Intérêt corpus :** vérifier sur les versions corrigées, avec des icônes fictives inertes, la conservation de la politique de rendu après actualisation de composants et la préservation des icônes légitimes. Aucun test exécuté.
- **Statut :** `à intégrer`
- **Sources :** https://symfony.com/blog/cve-2026-152730-xss-in-symfony-ux-icons-via-non-svg-elements-that-pages-turn-into-html-incomplete-fix-for-cve-2026-55877 ; https://osv.dev/vulnerability/CVE-2026-152730 ; https://bugzilla.redhat.com/show_bug.cgi?id=CVE-2026-152730

---

## 2026-12-26 — avis Gravitee

### 2026-12-23 — Gravitee API Management — sanitisation des pages documentaires

- **Famille :** `stored-xss`, `sanitizer`, `defensive-validation`
- **Contexte :** rendu des pages Markdown et AsciiDoc du Next Developer Portal.
- **Produit :** Gravitee API Management ; plages affectées selon le CNA : 4.4.0 à avant 4.10.44, 4.11.0 à avant 4.11.41, 4.12.0 à avant 4.12.35, 4.13.0 à avant 4.13.13, 4.14.0 à avant 4.14.3.
- **Navigateurs :** non précisés.
- **Identifiants :** CVE-2026-158933 / GHSA-62xx-c6q9-w96c.
- **Plateforme / source d'origine :** Gravitee, PR #23649 fusionnée le 3 décembre 2026 ; CVE publiée par VulnCheck le 23 décembre ; indexation appsec.fyi le 26 décembre.
- **Description non destructive :** le mainteneur harmonise la sanitisation des pages documentaires entre les composants du portail.
- **Intérêt corpus :** sur les versions corrigées, vérifier avec des documents fictifs inertes que les deux formats respectent la même politique de rendu et préservent les éléments de présentation autorisés. Aucun test exécuté.
- **Statut :** `à intégrer`
- **Sources :** https://github.com/gravitee-io/gravitee-api-management/pull/23649 ; https://www.cve.org/CVERecord?id=CVE-2026-158933 ; https://nvd.nist.gov/vuln/detail/cve-2026-158933 ; https://github.com/advisories/GHSA-62xx-c6q9-w96c

---

## 2026-12-26 — avis Symfony

### 2026-12-16 — Symfony UX Icons — cohérence de la sanitisation SVG

- **Famille :** `svg`, `sanitizer`, `defensive-validation`
- **Contexte :** rendu des icônes SVG locales dans les pages HTML.
- **Produit :** symfony/ux-icons >= 2.36.1 et < 2.36.5 ; >= 3.2.0 et < 3.9.1 ; correctifs 2.36.5 et 3.9.1.
- **Navigateurs :** moteurs et versions non précisés.
- **Identifiants :** CVE-2026-152729 / GHSA-8f38-pqj2-jg75 ; correctif complémentaire de CVE-2026-55877.
- **Plateforme / source d'origine :** Symfony, 16 décembre 2026 ; Anthropic OSS Scanner, correctif Nicolas Grekas.
- **Description non destructive :** le mainteneur documente un défaut résiduel de cohérence entre la validation et le rendu des icônes.
- **Intérêt corpus :** sur les versions corrigées, vérifier avec des icônes fictives inertes la conformité du rendu à la politique de sécurité, y compris après renouvellement du cache. Aucun test exécuté.
- **Statut :** `à intégrer`
- **Sources :** https://symfony.com/cve-2026-152729 ; https://www.cve.org/CVERecord?id=2026-152729 ; https://www.tenable.com/cve/CVE-2026-152729

---

## 2026-12-25 — avis Argo CD

### 2026-12-15 — Argo CD — intégrité du rendu SVG des badges

- **Famille :** `stored-xss`, `svg`, `contextual-escaping`
- **Contexte :** génération de badges d'état à partir de données applicatives.
- **Produit :** Argo CD à partir de 1.2.0 ; correctifs 3.4.19, 3.5.13 et 3.6.7 selon la branche ; aucun correctif 1.x/2.x indiqué par le mainteneur.
- **Navigateurs :** non précisés.
- **Identifiants :** CVE-2026-159568 / GHSA-88wr-8qw5-5gwv.
- **Plateforme / source d'origine :** avis mainteneur GitHub du 15 décembre ; publication CVE/NVD le 24 décembre.
- **Description non destructive :** défaut d'échappement des données dans les badges SVG générés.
- **Intérêt corpus :** vérifier sur une version corrigée, avec des données fictives inertes, la séparation du texte et du balisage dans les documents SVG générés. Aucun test exécuté.
- **Statut :** `à intégrer`
- **Sources :** https://github.com/argoproj/argo-cd/security/advisories/GHSA-88wr-8qw5-5gwv ; https://nvd.nist.gov/vuln/detail/cve-2026-159568

---

## 2026-12-25 — avis Poppler

### 2026-12-23 — Poppler — sécurité du rendu HTML issu de documents PDF

- **Famille :** `defensive-validation`, `contextual-escaping`
- **Contexte :** conversion PDF vers HTML, métadonnées et styles générés.
- **Produit :** Poppler pdftohtml jusqu'à 26.12.0 incluse ; correctif non confirmé.
- **Navigateurs :** non précisés.
- **Identifiants :** CVE-2026-158800 / GHSA-gpr7-9vqx-qwgm ; CVE-2026-158801 / GHSA-g7j4-8q4g-rvgg.
- **Plateforme / source d'origine :** VulnCheck (CNA), publication le 23 décembre ; actualisation OSV le 24 décembre.
- **Description non destructive :** deux défauts distincts de neutralisation des données documentaires dans le HTML généré.
- **Intérêt corpus :** vérifier la séparation des données et du balisage dans les sorties de conversion, avec des documents fictifs inertes et des assertions de conformité du rendu. Aucun test exécuté.
- **Statut :** `à intégrer`
- **Sources :** https://osv.dev/vulnerability/CVE-2026-158800 ; https://osv.dev/vulnerability/CVE-2026-158801 ; https://www.tenable.com/cve/CVE-2026-158800 ; https://www.tenable.com/cve/CVE-2026-158801

---

## 2026-12-25 — avis UX4G et Docutils

### 2026-12-24 — UX4G — cohérence du rendu des composants

- **Famille :** `dom-xss`, `defensive-validation`, `contextual-escaping`
- **Contexte :** composants d'interface réutilisables.
- **Produit :** UX4G Web Components avant 3.4.0 ; correctif 3.4.0.
- **Navigateurs :** non précisés.
- **Identifiants :** CVE-2026-158620, CVE-2026-158621, CVE-2026-158622, CVE-2026-158623.
- **Plateforme / source d'origine :** CERT-In, CIVN-2026-0629, 24 décembre ; CVE indexées le 25 décembre ; Parth Shethia et Mayank Yadav.
- **Description non destructive :** plusieurs composants présentent des défauts de neutralisation des données lors du rendu.
- **Intérêt corpus :** sur la version corrigée, vérifier la restitution littérale de données fictives inertes et la cohérence des garanties de rendu entre composants. Aucun test exécuté.
- **Statut :** `à intégrer`
- **Sources :** https://www.cert-in.org.in/s2cMainServlet?VLCODE=CIVN-2026-0629&pageid=PUBVLNOTES01 ; https://www.tenable.com/cve/CVE-2026-158620

### 2026-12-04 — Docutils — cohérence de l'échappement des descriptions d'images

- **Famille :** `defensive-validation`, `contextual-escaping`
- **Contexte :** conversion de documentation reStructuredText en HTML.
- **Produit :** Docutils avant 0.23.1 ; correctif 0.23.1.
- **Navigateurs :** non précisés.
- **Identifiants :** CVE-2026-144966 / GHSA-v94f-35v7-v735.
- **Plateforme / source d'origine :** VulnCheck ; CVE du 4 décembre, fiche GitLab actualisée le 22 décembre.
- **Description non destructive :** défaut de cohérence de l'échappement des descriptions d'images dans les générateurs HTML.
- **Intérêt corpus :** vérifier sur la version corrigée la restitution littérale de descriptions fictives inertes dans les différents formats HTML et le respect de la politique de rendu. Aucun test exécuté.
- **Statut :** `à intégrer`
- **Sources :** https://advisories.gitlab.com/pypi/docutils/CVE-2026-144966/ ; https://security-tracker.debian.org/tracker/CVE-2026-144966 ; https://pypi.org/project/docutils/0.23.1/

---

## 2026-12-25 — avis Huginn

### 2026-12-24 — Huginn — séparation du rendu des descriptions et des infobulles

- **Famille :** `stored-xss`, `defensive-validation`, `contextual-escaping`
- **Contexte :** rendu des descriptions de scénarios partagés et des composants d'aide.
- **Produit :** Huginn <= v2026.12.21 selon le mainteneur ; correctif v2026.12.25.
- **Navigateurs :** non précisés.
- **Identifiants :** CVE-2026-159648 / GHSA-8j9x-gppp-695h / GHSA-xxcv-245c-mpch.
- **Plateforme / source d'origine :** avis mainteneur GitHub du 24 décembre 2026 ; signalement yalinGenc704 ; CVE publié le 25 décembre.
- **Description non destructive :** le correctif sépare les descriptions utilisateur des composants d'aide HTML réservés à l'interface intégrée.
- **Intérêt corpus :** sur la version corrigée, vérifier avec des descriptions fictives inertes que le rendu reste conforme à la politique de sécurité après stockage et partage, et que les contrôles d'aide intégrés restent fonctionnels. Aucun test exécuté.
- **Statut :** `à intégrer`
- **Sources :** https://github.com/huginn/huginn/security/advisories/GHSA-8j9x-gppp-695h ; https://github.com/advisories/GHSA-xxcv-245c-mpch ; https://www.tenable.com/cve/CVE-2026-159648

---

## 2026-12-25 — avis AngularJS

### 2026-12-21 — AngularJS — validation de la provenance des ressources

- **Famille :** `dom-xss`, `defensive-validation`
- **Contexte :** politique de confiance des URL de ressources et de modèles.
- **Produit :** AngularJS >= 1.2.0-rc.3 ; projet libre en fin de vie ; correctifs NES 1.9.13, 1.5.30 et 1.4.18.
- **Navigateurs :** non précisés.
- **Identifiants :** CVE-2026-155759.
- **Plateforme / source d'origine :** HeroDevs (Marco Ippolito et George Kalpakas), publication du 21 décembre, fiche CVE actualisée le 23 décembre.
- **Description non destructive :** la politique de confiance ne garantit pas systématiquement la concordance entre l'origine effective d'une ressource et l'origine autorisée.
- **Intérêt corpus :** sur une version corrigée, vérifier avec des ressources fictives inertes que seules les origines explicitement autorisées sont acceptées ; distinct de CVE-2026-155758. Aucun test exécuté.
- **Statut :** `à intégrer`
- **Sources :** https://www.herodevs.com/vulnerability-directory/cve-2026-155759 ; https://www.cve.org/CVERecord?id=2026-155759 ; https://nvd.nist.gov/vuln/detail/cve-2026-155759

---

## 2026-12-24 — avis Open WebUI

### 2026-12-17 — Open WebUI — intégrité du rendu textuel des infobulles

- **Famille :** `html-injection`, `defensive-validation`, `contextual-escaping`
- **Contexte :** restitution des métadonnées de calendrier dans les interfaces partagées.
- **Produit :** Open WebUI >= 0.9.0 et < 0.12.4 ; correctif 0.12.4.
- **Navigateurs :** navigateur réel utilisé selon le mainteneur ; moteur non précisé.
- **Identifiants :** CVE-2026-154784 / GHSA-mr2p-7qj4-wg92.
- **Plateforme / source d'origine :** avis mainteneur GitHub du 17 décembre 2026 ; CVE publié le 24 décembre ; fullstackpotato (signalement), Classic298 (correctif).
- **Description non destructive :** le correctif rétablit le rendu textuel par défaut des infobulles. Le bulletin décrit une injection HTML/CSS, sans exécution JavaScript arbitraire établie.
- **Intérêt corpus :** sur la version corrigée, vérifier la restitution littérale de textes fictifs inertes et la stabilité de la présentation des composants partagés. Aucun test exécuté.
- **Statut :** `à intégrer`
- **Sources :** https://github.com/open-webui/open-webui/security/advisories/GHSA-mr2p-7qj4-wg92 ; https://www.rapid7.com/db/vulnerabilities/cve-2026-154784/

---

## 2026-12-24 — avis AngularJS

### 2026-12-21 — AngularJS — cohérence de la validation des liens

- **Famille :** `dom-xss`, `defensive-validation`
- **Contexte :** politique de sécurité des URL dans les composants de navigation.
- **Produit :** AngularJS 1.0.5 à 1.0.8 et à partir de 1.1.3 ; projet libre en fin de vie. Correctifs commerciaux NES 1.9.13, 1.5.30 et 1.4.18 ; migration recommandée.
- **Navigateurs :** non précisés.
- **Identifiants :** CVE-2026-155758.
- **Plateforme / source d'origine :** HeroDevs (CNA), Marco Ippolito et George Kalpakas ; publication le 21 décembre, fiche CVE actualisée le 23 décembre 2026.
- **Description non destructive :** application incohérente de la politique de validation des liens selon les composants et les modes de rendu.
- **Intérêt corpus :** sur les versions corrigées, vérifier avec des données inertes la conformité uniforme des liens à la politique de navigation ; privilégier des assertions sans exécution de script. Aucun test exécuté.
- **Statut :** `à intégrer`
- **Sources :** https://www.cve.org/CVERecord?id=2026-155758 ; https://www.herodevs.com/blog-posts/angularjs-security-release-3-new-cves-fixed-in-nes-december-2026

---

## 2026-12-24 — avis Sylius

### 2026-12-22 — Sylius Admin MCP Server Plugin — validation des redirections OAuth

- **Famille :** `stored-xss`, `defensive-validation`, `oauth`
- **Contexte :** intégrité des métadonnées de redirection des clients OAuth.
- **Produit :** Sylius Admin MCP Server Plugin >= 0.1.0 et < 0.2.2 ; corrigé en 0.2.2 selon CERT Polska.
- **Navigateurs :** non précisés.
- **Identifiants :** CVE-2026-151212 / GHSA-qgc5-x2ww-hfwf.
- **Plateforme / source d'origine :** CERT Polska, publication CVE du 22 décembre 2026 ; chercheur Nicholas Mullenski.
- **Description non destructive :** défaut de validation des destinations de redirection persistées dans le flux OAuth.
- **Intérêt corpus :** sur la version corrigée, vérifier la conformité des destinations à la politique OAuth avec des URL HTTPS fictives et des données inertes, ainsi que la conservation de cette politique après stockage. Aucun test exécuté.
- **Statut :** `à intégrer`
- **Sources :** https://cert.pl/en/posts/2026/12/CVE-2026-144751/ ; https://www.cve.org/CVERecord?id=CVE-2026-151212 ; https://osv.dev/vulnerability/CVE-2026-151212

---

## 2026-12-23 — avis sanitize-html

### 2026-11-11 — sanitize-html — cohérence du filtrage SVG animé

- **Famille :** `svg`, `sanitizer`, `browser-differential`
- **Contexte :** correctif complémentaire concernant les politiques de sanitisation autorisant les animations SVG ; configuration par défaut non affectée selon le bulletin.
- **Produit :** sanitize-html < 2.18.2 selon la plage GHSA ; versions 2.18.0 et 2.18.1 examinées dans le rapport ; corrigé en 2.18.2.
- **Navigateurs :** différence entre Chrome 156 et 137 rapportée par le chercheur ; autres moteurs non établis.
- **Identifiants :** CVE-2026-145156 / GHSA-8g6g-w2rq-xcmc ; avis antérieur lié GHSA-374f-7chj-9948.
- **Plateforme / source d'origine :** GitHub Security Advisory, publication initiale indiquée le 11 novembre 2026, actualisation et indexation OSV le 22 décembre 2026.
- **Description non destructive :** le bulletin documente un défaut résiduel de la protection du rendu SVG animé dans certaines politiques personnalisées.
- **Intérêt corpus :** sur la version corrigée, contrôler avec des documents SVG inertes que les politiques de rendu restent cohérentes pendant les animations et entre moteurs ; privilégier les assertions de conformité sans exécution de script. Aucun test exécuté.
- **Statut :** `à intégrer`
- **Sources :** https://github.com/advisories/GHSA-8g6g-w2rq-xcmc ; https://osv.dev/vulnerability/GHSA-8g6g-w2rq-xcmc

---

## 2026-12-23 — recherche PortSwigger

### 2026-12-22 — PortSwigger — limites des hypothèses syntaxiques en JavaScript

- **Famille :** `xss`, `svg`, `defensive-validation`
- **Contexte :** étude des limites des critères syntaxiques utilisés pour distinguer contenu textuel et contenu exécutable.
- **Produit :** JavaScript et rendu HTML/SVG ; aucun produit vulnérable ni version corrective spécifique identifié.
- **Navigateurs :** Chrome, validation rapportée par l'auteur ; version et compatibilité inter-moteurs non établies.
- **Identifiants :** publication technique ; aucun CVE/GHSA indiqué.
- **Plateforme / source d'origine :** PortSwigger Research, Gareth Heyes, 22 décembre 2026.
- **Description non destructive :** la recherche illustre que l'absence de certains signes de ponctuation ne constitue pas une garantie d'absence d'exécution JavaScript.
- **Intérêt corpus :** vérifier avec des textes fictifs inertes que les protections reposent sur l'échappement contextuel et les politiques de rendu plutôt que sur la seule présence de caractères particuliers ; contrôler la conservation du texte et la structure DOM attendue. Aucun test exécuté.
- **Statut :** `à intégrer`
- **Sources :** https://portswigger.net/research/xss-golfing-with-ai ; https://portswigger.net/research/cross-site-scripting-research

---

## 2026-12-22 — avis Symfony

### 2026-12-16 — Symfony UX Live Component — respect du type de contenu dans les vues d'erreur

- **Famille :** `dom-xss`, `defensive-validation`, `content-type`
- **Contexte :** cohérence entre les métadonnées des réponses HTTP et leur restitution dans les interfaces d'erreur.
- **Produit :** symfony/ux-live-component >= 2.5.0 et < 2.36.5 ; >= 3.0.0 et < 3.9.1 ; correctifs 2.36.5 et 3.9.1.
- **Navigateurs :** aucune divergence de moteur documentée.
- **Identifiants :** CVE-2026-152734 / GHSA-vvm9-9738-r68q.
- **Plateforme / source d'origine :** bulletin Symfony du 16 décembre 2026 ; signalement Anthropic OSS Scanner, correctif Nicolas Grekas.
- **Description non destructive :** le mainteneur a corrigé une incohérence entre le type de contenu déclaré et le mode de restitution des réponses dans la vue d'erreur.
- **Intérêt corpus :** sur les versions corrigées, vérifier avec des réponses fictives inertes que les représentations textuelles et JSON restent textuelles et que les politiques d'origine et de traitement des pièces jointes sont respectées. Aucun test exécuté.
- **Statut :** `à intégrer`
- **Sources :** https://symfony.com/cve-2026-152734 ; https://www.cve.org/CVERecord?id=2026-152734 ; https://github.com/symfony/ux/security/advisories/GHSA-vvm9-9738-r68q

---

## 2026-12-18 — recherche PortSwigger

### 2026-12-17 — PortSwigger — intégrité des métadonnées HTTP et du rendu

- **Famille :** `xss`, `defensive-validation`, `http-response-integrity`
- **Contexte :** cohérence des garanties de sécurité entre transport HTTP, cache navigateur et interprétation du contenu.
- **Produit :** navigateurs web et applications HTTP ; versions affectées et correctifs non établis ici.
- **Navigateurs :** Chrome, Firefox et Safari étudiés par l'auteur ; comportements variables selon le moteur.
- **Identifiants :** publication technique, aucun CVE identifié ici.
- **Plateforme / source d'origine :** PortSwigger Research, Gareth Heyes, 17 décembre 2026.
- **Description non destructive :** la recherche montre que l'intégrité des métadonnées de réponse est une condition de sécurité distincte de l'échappement du contenu applicatif.
- **Intérêt corpus :** ajouter des assertions défensives sur la validation des métadonnées HTTP, la cohérence du type de contenu et l'isolation du cache, avec des réponses fictives inertes en laboratoire local ; aucun contenu actif ni test exécuté.
- **Statut :** `à intégrer`
- **Sources :** https://portswigger.net/research/response-header-injection

---

## 2026-12-14 — méthodologie de validation PortSwigger

### 2026-12-11 — DOM Invader v3 — distinction entre flux de données et efficacité des protections

- **Famille :** `dom-xss`, `defensive-validation`
- **Contexte :** observation des flux de données côté client et des décisions de sécurité du navigateur.
- **Produit :** DOM Invader v3, livré avec Burp 2026.12.2.
- **Navigateurs :** navigateur intégré à Burp (Chromium) ; aucune comparaison inter-moteurs établie.
- **Identifiants :** publication technique, aucun CVE associé.
- **Plateforme / source d'origine :** PortSwigger Research, Gareth Heyes, 11 décembre 2026.
- **Description non destructive :** la nouvelle version distingue les flux observés des résultats de validation et présente les effets des politiques CSP et Trusted Types, notamment les violations signalées par le navigateur.
- **Intérêt corpus :** distinguer dans les résultats de régression la présence d'un flux, le respect des politiques de sécurité et la confirmation d'un défaut ; conserver les protections actives et utiliser exclusivement des données fictives inertes en environnement local. Apport méthodologique, pas un nouveau vecteur ni une validation expérimentale.
- **Statut :** `à intégrer`
- **Sources :** https://portswigger.net/research/dom-invader-v3

---

## 2026-12-08 — avis Angular

### 2026-12-03 — Angular — intégrité de la compilation des templates hybrides

- **Famille :** `dom-xss`, `template-safety`, `lifecycle`
- **Contexte :** séparation entre données textuelles et templates dans les applications hybrides Angular / AngularJS.
- **Produit :** @angular/upgrade ; branches 20, 21 et 22 antérieures respectivement à 20.3.36, 21.2.27 et 22.3.2 ; versions <= 19.2.25 hors support selon le mainteneur.
- **Navigateurs :** aucune divergence de moteur documentée.
- **Identifiants :** GHSA-xv7p-c2jx-4fj7 ; correctif complémentaire de GHSA-ffj9-42qx-f38h.
- **Plateforme / source d'origine :** avis mainteneur Angular sur GitHub, publié le 3 décembre 2026.
- **Description non destructive :** le correctif initial ne préservait pas systématiquement la séparation entre texte dynamique et template statique au cours du cycle de vie des composants hybrides. Le correctif complémentaire renforce cette séparation. Les applications Angular non hybrides ne sont pas concernées selon le mainteneur.
- **Intérêt corpus :** vérifier sur les versions corrigées la conservation littérale des textes fictifs et la cohérence du rendu des composants hybrides ; contrôler la version des dépendances. Aucun test exécuté.
- **Statut :** `à intégrer`
- **Sources :** https://github.com/angular/angular/security/advisories/GHSA-xv7p-c2jx-4fj7 ; https://github.com/angular/angular/security/advisories

---

## 2026-12-05 — avis SiYuan

### 2026-12-02 — Django — intégrité du rendu après troncature HTML

- **Famille :** `xss`, `html-truncation`, `contextual-escaping`
- **Contexte :** filtre de template `truncatechars_html` et méthode `Truncator.chars()` en mode HTML ; le bulletin signale un risque XSS dans un attribut HTML.
- **Produit :** Django branches 5.2, 6.0 et 6.1 ; correctifs 5.2.20, 6.0.11 et 6.1.4.
- **Navigateurs :** aucune divergence de moteur documentée.
- **Identifiants :** CVE-2026-115868.
- **Plateforme / source d'origine :** bulletin de sécurité Django du 2 décembre 2026 ; signalement JoeCyberTech.
- **Description non destructive :** vérifier en environnement local que les valeurs textuelles inertes restent confinées au contexte de rendu prévu après troncature, sans script ni accès réseau.
- **Intérêt corpus :** contrôle de régression de la cohérence de l'échappement contextuel après transformation de texte, complémentaire aux contrôles de sanitisation existants.
- **Statut :** `à intégrer` ; contrôle non exécuté.
- **Sources :** https://www.djangoproject.com/weblog/2026/dec/02/security-releases/ ; https://docs.djangoproject.com/en/dev/releases/5.2.20/ ; https://vulners.com/snyk/SNYK%3APYTHON-DJANGO-23325053

### 2026-11-17 — SiYuan — cohérence des protections du rendu collaboratif

- **Famille :** `stored-xss`, `dom-xss`
- **Contexte :** intégrité du rendu lors de la synchronisation collaborative.
- **Produit :** SiYuan ; versions 3.8.10 et 3.8.11-beta.1 concernées selon le mainteneur ; correctif 3.8.11.
- **Navigateurs :** Chromium et Electron mentionnés dans l'avis ; autres moteurs non évalués.
- **Identifiants :** CVE-2026-145078 / GHSA-62qw-cq6m-mrh6.
- **Plateforme / source d'origine :** avis mainteneur GitHub du 17 novembre 2026 ; publication CVE le 4 décembre 2026.
- **Description non destructive :** défaut de cohérence des protections entre le rendu initial et les mises à jour collaboratives ; risque de XSS stockée.
- **Intérêt corpus :** vérifier sur la version corrigée que les politiques de rendu sûr restent uniformes lors des mises à jour collaboratives, avec des documents fictifs inertes et sans exécution de code.
- **Statut :** `à intégrer`
- **Sources :** https://github.com/siyuan-note/siyuan/security/advisories/GHSA-62qw-cq6m-mrh6 ; https://secalerts.co/vulnerability/GHSA-62qw-cq6m-mrh6

---

## 2026-12-05 — avis OPNsense

### 2026-12-03 — OPNsense — intégrité du rendu des journaux en continu

- **Famille :** `dom-xss`, `contextual-escaping`
- **Contexte :** cohérence du traitement des données de journalisation entre réponses ordinaires et flux continus du tableau de bord.
- **Produit :** OPNsense >= 24.7 et < 25.7.3 selon le CVE ; correctif 25.7.3 publié le 9 septembre 2025.
- **Navigateurs :** non précisés.
- **Identifiants :** CVE-2026-144461.
- **Plateforme / source d'origine :** AISLE Research, Stanislav Fort ; publication CVE le 3 décembre 2026, indexation NVD le 4 décembre.
- **Description non destructive :** les garanties de traitement textuel des journaux n'étaient pas uniformes entre les chemins de restitution. Le journal des versions du mainteneur confirme la correction du traitement des flux des widgets.
- **Intérêt corpus :** comparer sur une version corrigée le rendu de journaux fictifs inertes dans les vues ordinaires et continues ; vérifier la conservation du texte et de la structure attendue. Aucun test exécuté.
- **Statut :** `à intégrer`
- **Sources :** https://github.com/opnsense/changelog/blob/master/community/25.7/25.7.3 ; https://www.cve.org/CVERecord?id=CVE-2026-144461 ; https://security-tracker.debian.org/tracker/CVE-2026-144461

---

## 2026-12-04 — avis Vue I18n

### 2026-11-12 — Vue I18n — intégrité du rendu des traductions HTML

- **Famille :** `sanitizer`, `parser-differential`, `dom-xss`
- **Contexte :** cohérence entre filtrage des traductions et rendu HTML côté client ou serveur.
- **Produit :** Vue I18n 9.14.5, 10.0.8, 11.1.10 à < 11.4.19 et 12.0.0-alpha.4 à < 12.0.0-alpha.10 ; correctifs de ces deux avis : 11.4.19 et 12.0.0-alpha.10.
- **Navigateurs :** Chrome mentionné pour le premier avis ; pas de matrice complète publiée dans les éléments vérifiés.
- **Identifiants :** CVE-2026-144407 / GHSA-7356-3q55-jvxm ; CVE-2026-144408 / GHSA-9qc3-h48f-7h96.
- **Plateforme / source d'origine :** avis mainteneur intlify du 12 novembre 2026 ; publication CVE le 3 décembre 2026.
- **Description non destructive :** deux défauts apparentés de cohérence entre le filtrage des traductions et leur interprétation HTML ; le second concerne spécifiquement le rendu serveur.
- **Intérêt corpus :** sur une version corrigée, comparer le rendu de traductions fictives inertes côté client et serveur, vérifier la conservation du texte et de la structure attendue, et privilégier le rendu textuel des traductions non fiables. Aucun test exécuté.
- **Statut :** `à intégrer`
- **Sources :** https://github.com/intlify/vue-i18n/security/advisories/GHSA-7356-3q55-jvxm ; https://github.com/intlify/vue-i18n/security/advisories/GHSA-9qc3-h48f-7h96 ; https://www.cve.org/CVERecord?id=CVE-2026-144407 ; https://www.cve.org/CVERecord?id=CVE-2026-144408

---

## 2026-12-04 — avis DOMPurify

### 2026-11-23 — DOMPurify — stabilité de la protection des templates

- **Famille :** `sanitizer`, `parser-differential`, `template-safety`
- **Contexte :** conservation des garanties de sûreté lors du rendu ultérieur d'un contenu filtré.
- **Produit :** DOMPurify < 3.5.0 ; correctif 3.5.0.
- **Navigateurs :** Chromium 156, Firefox 157 et WebKit 27.2 selon le mainteneur.
- **Identifiants :** CVE-2026-144292 / GHSA-hrxw-jjj6-2g2j.
- **Plateforme / source d'origine :** avis GitHub cure53 du 23 novembre 2026 ; CVE publié le 3 décembre 2026.
- **Description non destructive :** la garantie de sûreté des templates peut ne pas être conservée lors d'une transformation ultérieure du document filtré.
- **Intérêt corpus :** vérifier sur la version corrigée la stabilité du rendu de documents fictifs inertes et l'isolation des données non fiables vis-à-vis du moteur de templates. Aucun test exécuté.
- **Statut :** `à intégrer`
- **Sources :** https://github.com/cure53/DOMPurify/security/advisories/GHSA-hrxw-jjj6-2g2j ; https://www.tenable.com/cve/CVE-2026-144292

---

## 2026-12-03 — recherche PortSwigger et avis Rails

### 2026-12-02 — PortSwigger — HyperText Mischief Language

- **Famille :** `sanitizer`, `parser-differential`, `mxss`
- **Contexte :** étude comparative de quinze bibliothèques de filtrage HTML.
- **Produit :** plusieurs bibliothèques ; versions et correctifs non établis ici.
- **Navigateurs :** Safari pour certains écarts rapportés ; matrice complète non vérifiée.
- **Identifiants :** publication de recherche, aucun CVE attribué ici.
- **Plateforme / source d'origine :** PortSwigger Research, Gareth Heyes, 2 décembre 2026.
- **Description non destructive :** l'étude met en évidence des divergences de représentation entre filtres et navigateurs, notamment dans le traitement des caractères, des commentaires et des nouvelles fonctionnalités HTML.
- **Intérêt corpus :** comparer la structure DOM attendue à celle obtenue avec des documents fictifs inertes ; vérifier la stabilité du rendu et l'isolation du contenu non fiable. Aucun test exécuté.
- **Statut :** `à intégrer`
- **Sources :** https://portswigger.net/research/hypertext-mischief-language ; https://portswigger.net/research

### 2026-11-04 — Rails Action View — sûreté contextuelle de strip_tags

- **Famille :** `sanitizer`, `contextual-escaping`
- **Contexte :** distinction entre contenu textuel et valeur d'attribut HTML.
- **Produit :** actionview >= 8.1 et < 8.1.4.1 ; < 8.0.5.2 selon l'avis ; correctifs 8.1.4.1 et 8.0.5.2.
- **Navigateurs :** non précisés.
- **Identifiants :** CVE-2026-126070 / GHSA-rq8q-p985-fjq7.
- **Plateforme / source d'origine :** avis Rails, signalement HackerOne lucasluitjes.
- **Description non destructive :** le statut de sûreté du texte filtré ne garantit pas sa sûreté dans tous les contextes de rendu.
- **Intérêt corpus :** vérifier sur les versions corrigées que les chaînes ordinaires contenant de la ponctuation restent textuelles et que les attributs attendus sont conservés. Distinct de l'isolation concurrente déjà recensée. Aucun test exécuté.
- **Statut :** `à intégrer`
- **Sources :** https://github.com/rails/rails/security/advisories/GHSA-rq8q-p985-fjq7

---

## 2026-12-03 — avis Gitea

### 2026-11-15 — Gitea — intégrité des aperçus de références

```yaml
date_publication: 2026-11-15
date_veille: 2026-12-03
famille: stored-xss
contexte: "Rendu secondaire des aperçus de références et validation de la provenance des données."
produit: "Gitea ; version corrective 28.4.0 selon l'avis mainteneur ; plage affectée publiée inhabituelle, à confirmer."
navigateurs: []
identifiants: [GHSA-wmr3-xg9x-vc55]
statut: nouveau
source: https://github.com/go-gitea/gitea/security/advisories/GHSA-wmr3-xg9x-vc55
```

**Plateforme / origine.** Avis mainteneur GitHub publié par bircni le 15 novembre.

**Mécanisme et préconditions.** Confusion de provenance des données utilisées par un aperçu de référence dans une interface authentifiée ; perte des garanties de rendu sûr.

**Intérêt pour le corpus.** Vérifier localement, avec des objets fictifs et des textes ordinaires, que les aperçus utilisent exclusivement les données attendues et préservent leur caractère textuel. Contrôles non exécutés ; aucun navigateur particulier indiqué.

**Source primaire.** https://github.com/go-gitea/gitea/security/advisories/GHSA-wmr3-xg9x-vc55

---

## 2026-12-03 — avis SunEditor

### 2026-10-23 — SunEditor — cohérence du rendu des titres

```yaml
date_publication: 2026-10-23
date_veille: 2026-12-03
famille: stored-xss
contexte: "Préservation du caractère textuel des titres lors de l’initialisation de la navigation documentaire."
produit: "SunEditor <= 3.3.1 selon le mainteneur ; corrigé en 3.4.0"
navigateurs: []
identifiants: [CVE-2026-124493, GHSA-h9pq-57qf-vvfh, GHSA-pxmj-79fq-gv83]
statut: nouveau
source: https://github.com/JiHong88/suneditor/security/advisories/GHSA-h9pq-57qf-vvfh
```

**Plateforme / origine.** Avis mainteneur GitHub du 23 octobre, signalement iElloc ; indexation CVE le 8 novembre.

**Mécanisme et préconditions.** Perte des garanties de traitement textuel lors du rendu secondaire des titres dans le mode documentaire. Distinct du défaut du plugin Embed déjà recensé.

**Intérêt pour le corpus.** Vérifier en environnement local corrigé que les titres fictifs contenant des caractères de ponctuation restent du texte, que le rendu initial et les mises à jour sont cohérents et que la structure DOM attendue est conservée. Aucun contenu actif ni test exécuté. Navigateurs non précisés par les sources.

**Source primaire.** https://github.com/JiHong88/suneditor/security/advisories/GHSA-h9pq-57qf-vvfh

**Recoupement.** https://github.com/advisories/GHSA-pxmj-79fq-gv83 (avis indexé non revu, renvoyant à l’avis mainteneur).

---

## 2026-12-02 — avis Rails et Symfony

### 2026-11-02 — Rails HTML Sanitizer — isolation des politiques

```yaml
date_publication: 2026-11-02
date_veille: 2026-12-02
famille: sanitizer
contexte: "Isolation des configurations de filtrage dans les applications multithread."
produit: "rails-html-sanitizer < 1.7.2 ; corrigé en 1.7.2"
navigateurs: []
identifiants: [CVE-2026-128069, GHSA-h7wh-q2qr-458c]
statut: nouveau
source: https://github.com/advisories/GHSA-h7wh-q2qr-458c
```

**Plateforme / origine.** Avis mainteneur Rails ; signalement HackerOne par hiumee.

**Mécanisme et préconditions.** État de filtrage partagé entre appels concurrents utilisant des politiques distinctes.

**Intérêt pour le corpus.** Vérifier l’isolation des configurations par tests unitaires avec données textuelles ordinaires et contrôle de version. Tests non exécutés.

**Source primaire.** https://github.com/advisories/GHSA-h7wh-q2qr-458c

### 2026-11-24 — Symfony UX Icons — correctifs complémentaires

```yaml
date_publication: 2026-11-24
date_veille: 2026-12-02
famille: svg
contexte: "Intégrité de la sanitisation des icônes SVG intégrées."
produit: "2.17.0 à 2.36.2 et 3.0 à 3.8.0 selon CVE ; corrigé en 2.36.3 et 3.8.1"
navigateurs: []
identifiants: [CVE-2026-133775, CVE-2026-133776]
statut: nouveau
source: https://symfony.com/blog/cve-2026-133775-xss-in-symfony-ux-icons-via-scripts-nested-in-svg-style-elements-incomplete-fix-for-cve-2026-55877
```

**Plateforme / origine.** Avis mainteneur Symfony du 24 novembre.

**Mécanisme et préconditions.** Correctifs incomplets de CVE-2026-55877 concernant le filtrage et la sérialisation des icônes provenant de sources non fiables.

**Intérêt pour le corpus.** Contrôler la version et vérifier que les icônes ordinaires conservent leur rendu après mise à jour ; auditer les sources d’icônes. Tests non exécutés.

**Source primaire.** https://symfony.com/blog/cve-2026-133775-xss-in-symfony-ux-icons-via-scripts-nested-in-svg-style-elements-incomplete-fix-for-cve-2026-55877

**Second avis primaire.** https://symfony.com/blog/cve-2026-133776-xss-in-symfony-ux-icons-via-text-that-sanitized-icons-contain-unescaped-incomplete-fix-for-cve-2026-55877

---

## 2026-12-02 — avis Corteza

### 2026-10-19 — Corteza — intégrité de la sanitisation

```yaml
date_publication: 2026-10-19
date_veille: 2026-12-02
famille: stored-xss
contexte: "Rendu des titres du calendrier Compose après traitement des données persistées."
produit: "Corteza >= 2022.3.0, < 2026.9.0 ; corrigé en 2026.9.0"
navigateurs: []
identifiants: [GHSA-j8cx-q7xw-8r7f]
statut: nouveau
source: https://github.com/cortezaproject/corteza/security/advisories/GHSA-j8cx-q7xw-8r7f
```

**Plateforme / origine.** Avis de sécurité du projet Corteza.

**Mécanisme et préconditions.** Défaut de préservation des garanties de sanitisation lors du traitement des données riches ; concerne les utilisateurs autorisés à créer des enregistrements affichés dans un calendrier.

**Test de régression non destructif.** Vérifier avec des textes fictifs que les titres restent du texte et que le rendu ne crée aucun élément inattendu.

**Intérêt pour le corpus.** Vérifier les garanties de sécurité de bout en bout, de la persistance au rendu. Test non exécuté.

**Source primaire.** https://github.com/cortezaproject/corteza/security/advisories/GHSA-j8cx-q7xw-8r7f

---

## 2026-10-16 — advisories Filament, IBM et correctifs MathLive

### 2026-10-14 — Filament — nom de tenant dans l'infobulle — GHSA-9f9v-vm6w-3wx6

```yaml
date_publication: 2026-10-14
date_veille: 2026-10-16
famille: stored-xss
contexte: "Le nom de tenant est échappé dans le menu standard mais rendu comme HTML dans l'infobulle du menu lorsque la barre latérale du bureau est repliée."
produit: "filament/filament >=3.0.0 <3.3.57 ; >=4.0.0 <4.15.2 ; >=5.0.0 <5.10.2 ; corrigé en 3.3.57, 4.15.2, 5.10.2"
navigateurs: []
identifiants: [GHSA-9f9v-vm6w-3wx6]
statut: nouveau
source: https://github.com/filamentphp/filament/security/advisories/GHSA-9f9v-vm6w-3wx6
```

**Plateforme / origine.** Advisory GitHub publié par le mainteneur Filament.

**Mécanisme et préconditions.** Le nom de tenant est échappé dans le menu standard mais rendu comme HTML dans l'infobulle du menu lorsque la barre latérale du bureau est repliée. Panneau multi-tenant, barre latérale desktop repliable ; contrôle du nom de tenant et accès de la victime à ce tenant, puis affichage de l'infobulle.

**PoC neutralisée.** Nom de tenant factice avec caractères <, >, guillemets et esperluette ; comparer le texte et les nœuds DOM de l'infobulle et du menu sans attribut actif.

**Intérêt pour le corpus.** Assurer le même échappement dans les composants texte et tooltip.

**Source primaire.** https://github.com/filamentphp/filament/security/advisories/GHSA-9f9v-vm6w-3wx6

### 2026-10-08 — Filament — extension de fichier issue du nom client — GHSA-q2ph-j76w-c7qx

```yaml
date_publication: 2026-10-08
date_veille: 2026-10-16
famille: stored-xss
contexte: "FileUpload concatène un ULID et l'extension fournie par le client, alors que la validation s'appuie sur le MIME détecté ; un stockage public same-origin peut servir un type actif d'après l'extension."
produit: "filament/forms >=3.0.0 <3.3.56 ; >=4.0.0 <4.15.0 ; >=5.0.0 <5.10.0 ; corrigé en 3.3.56, 4.15.0, 5.10.0"
navigateurs: []
identifiants: [GHSA-q2ph-j76w-c7qx]
statut: nouveau
source: https://github.com/filamentphp/filament/security/advisories/GHSA-q2ph-j76w-c7qx
```

**Plateforme / origine.** Advisory GitHub publié par le mainteneur Filament.

**Mécanisme et préconditions.** FileUpload concatène un ULID et l'extension fournie par le client, alors que la validation s'appuie sur le MIME détecté ; un stockage public same-origin peut servir un type actif d'après l'extension. Utilisateur authentifié autorisé à déposer un fichier ; disque public, origine applicative, Content-Type dérivé de l'extension ; consultation ultérieure du fichier.

**PoC neutralisée.** Téléverser en laboratoire un fichier texte inerte au nom à extension incohérente avec son MIME ; vérifier nom stocké, Content-Type, Content-Disposition et origine, sans contenu exécutable.

**Intérêt pour le corpus.** Découpler extension contrôlée par le client, type détecté et politique de restitution des fichiers.

**Source primaire.** https://github.com/filamentphp/filament/security/advisories/GHSA-q2ph-j76w-c7qx

### 2026-10-08 — Filament — aperçu de bloc RichEditor importé — GHSA-9g92-9qj5-cqjc

```yaml
date_publication: 2026-10-08
date_veille: 2026-10-16
famille: dom-xss
contexte: "Lors d'un collage ou glisser-déposer de HTML externe, le RichEditor décode la métadonnée data-preview d'un bloc personnalisé et l'affiche sans sanitisation."
produit: "filament/forms >=4.0.0 <4.15.0 ; >=5.0.0 <5.10.0 ; corrigé en 4.15.0, 5.10.0"
navigateurs: []
identifiants: [GHSA-9g92-9qj5-cqjc]
statut: nouveau
source: https://github.com/filamentphp/filament/security/advisories/GHSA-9g92-9qj5-cqjc
```

**Plateforme / origine.** Advisory GitHub publié par le mainteneur Filament.

**Mécanisme et préconditions.** Lors d'un collage ou glisser-déposer de HTML externe, le RichEditor décode la métadonnée data-preview d'un bloc personnalisé et l'affiche sans sanitisation. Utilisateur colle ou dépose dans RichEditor un bloc personnalisé provenant d'une source HTML non fiable.

**PoC neutralisée.** Importer un bloc de prévisualisation avec une valeur data-preview composée uniquement de texte sentinelle et de délimiteurs HTML inertes ; vérifier que le décodage ne crée aucun nœud inattendu.

**Intérêt pour le corpus.** Appliquer la sanitisation après décodage des métadonnées, au dernier sink de prévisualisation.

**Source primaire.** https://github.com/filamentphp/filament/security/advisories/GHSA-9g92-9qj5-cqjc

### 2026-09-28 — IBM DataPower Gateway — XSS dans la Web UI — CVE-2026-14990

```yaml
date_publication: 2026-09-28
date_veille: 2026-10-16
famille: autre
contexte: "XSS de l'interface Web DataPower ; IBM confirme qu'un utilisateur non authentifié peut injecter du JavaScript dans l'interface, sans publier dans ce bulletin le sink exact."
produit: "IBM DataPower Gateway 10.6.0.0 à 10.6.0.10 ; corrigé en 10.6.0.11 (DT501991)"
navigateurs: []
identifiants: [CVE-2026-14990]
statut: nouveau
source: https://www.ibm.com/support/pages/node/7289790
```

**Plateforme / origine.** Bulletin de sécurité IBM.

**Mécanisme et préconditions.** XSS de l'interface Web DataPower ; IBM confirme qu'un utilisateur non authentifié peut injecter du JavaScript dans l'interface, sans publier dans ce bulletin le sink exact. Accès réseau à l'interface concernée ; interaction utilisateur requise selon CVSS IBM ; mécanisme précis non documenté dans le bulletin.

**PoC neutralisée.** Marqueurs textuels uniques dans les champs autorisés d'un banc de test isolé ; contrôler encodage de sortie et absence de nouveaux nœuds, sans exécuter de script.

**Intérêt pour le corpus.** Régression de l'échappement des entrées non authentifiées vers l'interface de gestion ; priorité de mise à niveau élevée (CVSS 9.3 IBM).

**Source primaire.** https://www.ibm.com/support/pages/node/7289790

### 2026-10-09 — MathLive — attributs SVG/HTML/MathML dérivés de LaTeX — MathLive 0.111.1 2026-10-09

```yaml
date_publication: 2026-10-09
date_veille: 2026-10-16
famille: parser-differential
contexte: "Plusieurs frontières LaTeX → markup : option shadow de \\enclose écrite comme attribut SVG non cité ; valeurs \\htmlData / \\href mal citées ; notation \\enclose non échappée en MathML ; texte d'accessibilité injecté en HTML ; valeurs CSS insuffisamment validées."
produit: "MathLive avant 0.111.1 ; correctif publié dans 0.111.1"
navigateurs: []
identifiants: []
statut: nouveau
source: https://github.com/arnog/mathlive/blob/master/CHANGELOG.md
```

**Plateforme / origine.** Changelog de l'éditeur MathLive.

**Mécanisme et préconditions.** Plusieurs frontières LaTeX → markup : option shadow de \enclose écrite comme attribut SVG non cité ; valeurs \htmlData / \href mal citées ; notation \enclose non échappée en MathML ; texte d'accessibilité injecté en HTML ; valeurs CSS insuffisamment validées. Application convertissant du LaTeX non fiable en HTML, SVG ou MathML puis insérant ce rendu dans le DOM ; selon la variante, convertLatexToMarkup, math-span/math-div ou renderMathInElement.

**PoC neutralisée.** Utiliser seulement des valeurs sentinelles avec espaces, guillemets, esperluettes et séparateurs dans les options LaTeX ; inspecter les attributs sérialisés et DOM, sans événements, scripts ni URL externes.

**Intérêt pour le corpus.** Tester les changements de représentation entre grammaire LaTeX, échappement d'attributs SVG/HTML/MathML et rendu final ; ne pas compter uniquement sur la sanitisation du HTML en entrée.

**Source primaire.** https://github.com/arnog/mathlive/blob/master/CHANGELOG.md

## 2026-10-10 — rattrapage des advisories DOMSanitizer et Indico

### 2026-09-28 — DOMSanitizer <=1.0.15 — CVE-2026-100370

```yaml
date_publication: 2026-09-28
date_veille: 2026-10-10
famille: sanitizer
contexte: "validation incomplète des URL data: encodées dans isDangerousUrl"
produit: "DOMSanitizer <=1.0.15"
navigateurs: []
identifiants: [CVE-2026-100370]
statut: nouveau
source: https://github.com/rhukster/dom-sanitizer/security/advisories
```

**Origine.** Advisory et correctif fournisseur.

**Description non destructive.** validation incomplète des URL data: encodées dans isDangerousUrl. Tester avec des domaines et marqueurs textuels sentinelles, sans code actif ni exfiltration.

**Intérêt pour le corpus.** Vérifier la cohérence du contrôle des URL et de l'échappement à la frontière entre entrée, sanitisation et rendu. Correctif : DOMSanitizer 1.0.16 ou Indico 3.3.13 selon le cas.

**Sources.** https://github.com/rhukster/dom-sanitizer/security/advisories

### 2026-10-01 — DOMSanitizer <=1.0.15 — CVE-2026-103686

```yaml
date_publication: 2026-10-01
date_veille: 2026-10-10
famille: sanitizer
contexte: "validation insuffisante des URL dans certains attributs HTML"
produit: "DOMSanitizer <=1.0.15"
navigateurs: []
identifiants: [CVE-2026-103686]
statut: nouveau
source: https://github.com/rhukster/dom-sanitizer/security/advisories/GHSA-mrpv-6x26-mf6c
```

**Origine.** Advisory et correctif fournisseur.

**Description non destructive.** validation insuffisante des URL dans certains attributs HTML. Tester avec des domaines et marqueurs textuels sentinelles, sans code actif ni exfiltration.

**Intérêt pour le corpus.** Vérifier la cohérence du contrôle des URL et de l'échappement à la frontière entre entrée, sanitisation et rendu. Correctif : DOMSanitizer 1.0.16 ou Indico 3.3.13 selon le cas.

**Sources.** https://github.com/rhukster/dom-sanitizer/security/advisories/GHSA-mrpv-6x26-mf6c

### 2026-10-01 — DOMSanitizer <=1.0.15 — CVE-2026-103687

```yaml
date_publication: 2026-10-01
date_veille: 2026-10-10
famille: svg
contexte: "validation incomplète des URL dans le contexte SVG"
produit: "DOMSanitizer <=1.0.15"
navigateurs: []
identifiants: [CVE-2026-103687]
statut: nouveau
source: https://github.com/rhukster/dom-sanitizer/security/advisories/GHSA-cjfg-j8jp-5xvc
```

**Origine.** Advisory et correctif fournisseur.

**Description non destructive.** validation incomplète des URL dans le contexte SVG. Tester avec des domaines et marqueurs textuels sentinelles, sans code actif ni exfiltration.

**Intérêt pour le corpus.** Vérifier la cohérence du contrôle des URL et de l'échappement à la frontière entre entrée, sanitisation et rendu. Correctif : DOMSanitizer 1.0.16 ou Indico 3.3.13 selon le cas.

**Sources.** https://github.com/rhukster/dom-sanitizer/security/advisories/GHSA-cjfg-j8jp-5xvc

### 2026-08-25 — Indico <3.3.13 — CVE-2026-107396

```yaml
date_publication: 2026-08-25
date_veille: 2026-10-10
famille: stored-xss
contexte: "contrôle incomplet des URL dans les champs de liens personnalisés"
produit: "Indico <3.3.13"
navigateurs: []
identifiants: [CVE-2026-107396]
statut: nouveau
source: https://github.com/indico/indico/security/advisories/GHSA-c4wc-ggrj-jg9v
```

**Origine.** Advisory et correctif fournisseur.

**Description non destructive.** contrôle incomplet des URL dans les champs de liens personnalisés. Tester avec des domaines et marqueurs textuels sentinelles, sans code actif ni exfiltration.

**Intérêt pour le corpus.** Vérifier la cohérence du contrôle des URL et de l'échappement à la frontière entre entrée, sanitisation et rendu. Correctif : DOMSanitizer 1.0.16 ou Indico 3.3.13 selon le cas.

**Sources.** https://github.com/indico/indico/security/advisories/GHSA-c4wc-ggrj-jg9v

### 2026-08-25 — Indico <3.3.13 — CVE-2026-107397

```yaml
date_publication: 2026-08-25
date_veille: 2026-10-10
famille: dom-xss
contexte: "neutralisation incomplète dans l'interface de conflit de modifications concurrentes de comptes rendus"
produit: "Indico <3.3.13"
navigateurs: []
identifiants: [CVE-2026-107397]
statut: nouveau
source: https://github.com/indico/indico/security/advisories/GHSA-cw24-x4mj-fw3q
```

**Origine.** Advisory et correctif fournisseur.

**Description non destructive.** neutralisation incomplète dans l'interface de conflit de modifications concurrentes de comptes rendus. Tester avec des domaines et marqueurs textuels sentinelles, sans code actif ni exfiltration.

**Intérêt pour le corpus.** Vérifier la cohérence du contrôle des URL et de l'échappement à la frontière entre entrée, sanitisation et rendu. Correctif : DOMSanitizer 1.0.16 ou Indico 3.3.13 selon le cas.

**Sources.** https://github.com/indico/indico/security/advisories/GHSA-cw24-x4mj-fw3q


## 2026-10-11 — rattrapage des advisories SiYuan et Ghost

### 2026-10-09 — SiYuan — GHSA-fmj3-xc2f-6w4w

```yaml
date_publication: 2026-10-09
date_veille: 2026-10-11
famille: dom-xss
contexte: "schéma de redirection après authentification non filtré pouvant déclencher du JavaScript dans l'origine du noyau"
produit: "SiYuan"
navigateurs: []
identifiants: [GHSA-fmj3-xc2f-6w4w]
statut: nouveau
source: https://github.com/siyuan-note/siyuan/security/advisories/GHSA-fmj3-xc2f-6w4w
```

**Plateforme / origine.** Advisory de sécurité du fournisseur sur GitHub.

**Description non destructive.** schéma de redirection après authentification non filtré pouvant déclencher du JavaScript dans l'origine du noyau. Utiliser exclusivement des URL de domaine sentinelle, documents et balises inertes, et comparer la représentation acceptée à celle rendue, sans déclenchement de script.

**Intérêt pour le corpus.** Régression de validation contextuelle (URL, MIME, SVG, HTML embarqué) et de persistance entre la donnée source et son rendu. Vérifier le correctif et les préconditions détaillées dans l'advisory primaire.

**Source.** https://github.com/siyuan-note/siyuan/security/advisories/GHSA-fmj3-xc2f-6w4w

### 2026-10-09 — SiYuan — GHSA-hhvq-jqv9-pgjq

```yaml
date_publication: 2026-10-09
date_veille: 2026-10-11
famille: stored-xss
contexte: "lien KaTeX non fiable dans les blocs mathématiques du chemin éditeur local"
produit: "SiYuan"
navigateurs: []
identifiants: [GHSA-hhvq-jqv9-pgjq]
statut: nouveau
source: https://github.com/siyuan-note/siyuan/security/advisories/GHSA-hhvq-jqv9-pgjq
```

**Plateforme / origine.** Advisory de sécurité du fournisseur sur GitHub.

**Description non destructive.** lien KaTeX non fiable dans les blocs mathématiques du chemin éditeur local. Utiliser exclusivement des URL de domaine sentinelle, documents et balises inertes, et comparer la représentation acceptée à celle rendue, sans déclenchement de script.

**Intérêt pour le corpus.** Régression de validation contextuelle (URL, MIME, SVG, HTML embarqué) et de persistance entre la donnée source et son rendu. Vérifier le correctif et les préconditions détaillées dans l'advisory primaire.

**Source.** https://github.com/siyuan-note/siyuan/security/advisories/GHSA-hhvq-jqv9-pgjq

### 2026-09-17 — Ghost >=6.22.1 <6.64.0 — GHSA-gfjp-2p8f-94qv

```yaml
date_publication: 2026-09-17
date_veille: 2026-10-11
famille: stored-xss
contexte: "fichiers stockés localement servis avec un type MIME dérivé de l'extension sans restriction de contenu actif"
produit: "Ghost >=6.22.1 <6.64.0"
navigateurs: []
identifiants: [GHSA-gfjp-2p8f-94qv]
statut: nouveau
source: https://github.com/TryGhost/Ghost/security/advisories/GHSA-gfjp-2p8f-94qv
```

**Plateforme / origine.** Advisory de sécurité du fournisseur sur GitHub.

**Description non destructive.** fichiers stockés localement servis avec un type MIME dérivé de l'extension sans restriction de contenu actif. Utiliser exclusivement des URL de domaine sentinelle, documents et balises inertes, et comparer la représentation acceptée à celle rendue, sans déclenchement de script.

**Intérêt pour le corpus.** Régression de validation contextuelle (URL, MIME, SVG, HTML embarqué) et de persistance entre la donnée source et son rendu. Vérifier le correctif et les préconditions détaillées dans l'advisory primaire.

**Source.** https://github.com/TryGhost/Ghost/security/advisories/GHSA-gfjp-2p8f-94qv

### 2026-10-01 — Ghost — GHSA-hqq2-xqr2-fmx2

```yaml
date_publication: 2026-10-01
date_veille: 2026-10-11
famille: svg
contexte: "fichiers SVG non assainis dans les imports de contenu"
produit: "Ghost"
navigateurs: []
identifiants: [GHSA-hqq2-xqr2-fmx2]
statut: nouveau
source: https://github.com/TryGhost/Ghost/security/advisories/GHSA-hqq2-xqr2-fmx2
```

**Plateforme / origine.** Advisory de sécurité du fournisseur sur GitHub.

**Description non destructive.** fichiers SVG non assainis dans les imports de contenu. Utiliser exclusivement des URL de domaine sentinelle, documents et balises inertes, et comparer la représentation acceptée à celle rendue, sans déclenchement de script.

**Intérêt pour le corpus.** Régression de validation contextuelle (URL, MIME, SVG, HTML embarqué) et de persistance entre la donnée source et son rendu. Vérifier le correctif et les préconditions détaillées dans l'advisory primaire.

**Source.** https://github.com/TryGhost/Ghost/security/advisories/GHSA-hqq2-xqr2-fmx2

### 2026-10-01 — Ghost — GHSA-69qc-f5m6-889c

```yaml
date_publication: 2026-10-01
date_veille: 2026-10-11
famille: stored-xss
contexte: "prévisualisations de cartes Embed conservant du contenu HTML non fiable"
produit: "Ghost"
navigateurs: []
identifiants: [GHSA-69qc-f5m6-889c]
statut: nouveau
source: https://github.com/TryGhost/Ghost/security/advisories/GHSA-69qc-f5m6-889c
```

**Plateforme / origine.** Advisory de sécurité du fournisseur sur GitHub.

**Description non destructive.** prévisualisations de cartes Embed conservant du contenu HTML non fiable. Utiliser exclusivement des URL de domaine sentinelle, documents et balises inertes, et comparer la représentation acceptée à celle rendue, sans déclenchement de script.

**Intérêt pour le corpus.** Régression de validation contextuelle (URL, MIME, SVG, HTML embarqué) et de persistance entre la donnée source et son rendu. Vérifier le correctif et les préconditions détaillées dans l'advisory primaire.

**Source.** https://github.com/TryGhost/Ghost/security/advisories/GHSA-69qc-f5m6-889c

### 2026-09-17 — Ghost <6.64.0 — GHSA-v3xr-g6p2-fvgv

```yaml
date_publication: 2026-09-17
date_veille: 2026-10-11
famille: stored-xss
contexte: "réponses oEmbed photo externes injectées dans le contenu des articles"
produit: "Ghost <6.64.0"
navigateurs: []
identifiants: [GHSA-v3xr-g6p2-fvgv]
statut: nouveau
source: https://github.com/TryGhost/Ghost/security/advisories/GHSA-v3xr-g6p2-fvgv
```

**Plateforme / origine.** Advisory de sécurité du fournisseur sur GitHub.

**Description non destructive.** réponses oEmbed photo externes injectées dans le contenu des articles. Utiliser exclusivement des URL de domaine sentinelle, documents et balises inertes, et comparer la représentation acceptée à celle rendue, sans déclenchement de script.

**Intérêt pour le corpus.** Régression de validation contextuelle (URL, MIME, SVG, HTML embarqué) et de persistance entre la donnée source et son rendu. Vérifier le correctif et les préconditions détaillées dans l'advisory primaire.

**Source.** https://github.com/TryGhost/Ghost/security/advisories/GHSA-v3xr-g6p2-fvgv


## 2026-10-15 — rattrapage YouTrack

### 2026-10-01 — YouTrack CVE-2026-103493

```yaml
date_publication: 2026-10-01
date_veille: 2026-10-15
famille: stored-xss
contexte: "rendu de contenu Mermaid et LaTeX"
produit_version: "JetBrains YouTrack avant 2026.2.19422"
navigateurs: "Navigateurs exécutant l'interface web ; moteur non spécifié"
identifiants: [CVE-2026-103493]
plateforme_source: "JetBrains / GitHub Advisory Database"
statut: nouveau
sources:
  - https://github.com/advisories/GHSA-6qqm-669w-6778
  - https://www.jetbrains.com/privacy-security/issues-fixed/
```

**Description.** Validation ou encodage contextuel insuffisant de contenu non fiable dans le rendu de contenu Mermaid et LaTeX. **Régression neutralisée :** utiliser une chaîne sentinelle contenant uniquement des caractères de frontière HTML inertes, vérifier le texte final, les nœuds DOM et l'absence de création d'élément inattendu ; aucun script ni requête externe.

**Intérêt pour le corpus.** Vérifier la cohérence de l'assainissement entre format source, conversion en HTML et composant d'affichage, avant/après 2026.2.19422. Source : https://github.com/advisories/GHSA-6qqm-669w-6778.

### 2026-09-30 — YouTrack CVE-2026-100275

```yaml
date_publication: 2026-09-30
date_veille: 2026-10-15
famille: stored-xss
contexte: "notification d'erreur de workflow affichée dans une interface toast"
produit_version: "JetBrains YouTrack avant 2026.2.19197"
navigateurs: "Navigateurs exécutant l'interface web ; moteur non spécifié"
identifiants: [CVE-2026-100275]
plateforme_source: "JetBrains / GitHub Advisory Database"
statut: nouveau
sources:
  - https://github.com/advisories/GHSA-fw7c-qpvf-j7qx
  - https://www.jetbrains.com/privacy-security/issues-fixed/
```

**Description.** Validation ou encodage contextuel insuffisant de contenu non fiable dans le notification d'erreur de workflow affichée dans une interface toast. **Régression neutralisée :** utiliser une chaîne sentinelle contenant uniquement des caractères de frontière HTML inertes, vérifier le texte final, les nœuds DOM et l'absence de création d'élément inattendu ; aucun script ni requête externe.

**Intérêt pour le corpus.** Vérifier la cohérence de l'assainissement entre format source, conversion en HTML et composant d'affichage, avant/après 2026.2.19197. Source : https://github.com/advisories/GHSA-fw7c-qpvf-j7qx.

## 2026-10 — divulgations et indexations vérifiées

### 2026-10-08 — JHipster — ContentType de Blob persisté puis réutilisé dans un document `blob:` de même origine

- **Date de publication :** 2026-10-08 (GHSA/OSV).
- **Date de veille :** 2026-10-09.
- **Famille :** stored-xss, dom-xss, autre (MIME / blob origin).
- **Contexte :** les applications générées peuvent stocker des champs Blob avec une propriété `ContentType` contrôlée par un utilisateur disposant du droit d'écriture. Le helper client généré `openFile` réutilise ce MIME pour créer un `Blob`, puis ouvre son URL `blob:` dans une nouvelle fenêtre. Un contenu interprétable comme document actif peut alors se retrouver dans un contexte d'origine applicative selon CSP et navigateur.
- **Produit :** generator-jhipster < 9.4.0 (exemple analysé : 9.2.0), react-jhipster < 1.1.0 ; corrigés respectivement en 9.4.0 et 1.1.0. Les applications déjà générées doivent être auditées/corrigées indépendamment de la version du générateur installée.
- **Navigateurs :** non spécifiés ; comportement `blob:`, origine et CSP à confirmer sur Chromium, Firefox et WebKit dans le laboratoire.
- **Identifiants :** CVE-2026-107303 ; GHSA-9ffp-22j7-56r2.
- **Plateforme / source d'origine :** advisory fournisseur JHipster / GitHub Security Advisory ; recoupement OSV et correctif fournisseur.
- **Description non destructive :** créer une entité de laboratoire avec champ Blob contenant uniquement une chaîne sentinelle et un `ContentType` déclaré discordant. Observer persistance REST, valeur retournée, `Blob.type`, création d'URL objet et origine/document résultants, sans contenu actif ni appel d'API privilégiée. Tester les combinaisons MIME permis/refusés et la CSP.
- **Intérêt corpus :** `authenticated entity write -> Blob bytes + user-controlled ContentType -> persistence -> REST -> generated UI openFile -> Blob MIME -> object URL -> document origin/CSP`. Distinct de PrivateBin : défaut introduit par des templates de générateur et propagation d'une métadonnée MIME persistée à travers API et composants Angular/React/Vue.
- **Statut :** à intégrer.
- **Sources :** https://github.com/jhipster/generator-jhipster/security/advisories/GHSA-9ffp-22j7-56r2 ; correctif : https://github.com/jhipster/generator-jhipster/commit/efe95edd4dedc3379735094936439410a51ce3d9 ; https://osv.dev/vulnerability/GHSA-9ffp-22j7-56r2


### 2026-10-05 — Handlebars < 4.7.10 — JavaScript précompilé sûr isolément, mais rupture de frontière HTML `<script>` (indexé 2026-10-08)

- **Date de publication :** 2026-10-05 (advisory fournisseur ; publication GHSA/OSV le 2026-10-08).
- **Date de veille :** 2026-10-09.
- **Famille :** parser-differential, sanitizer, autre (sérialisation contextuelle).
- **Contexte :** `Handlebars.precompile()` générait du code JavaScript dans lequel le texte statique était échappé pour une chaîne JavaScript, mais non pour l'intégration dans un élément HTML `script`. Le parseur HTML interprète la séquence de fermeture de `script` même lorsqu'elle figure dans une chaîne JavaScript, ce qui peut changer les frontières du document lorsque du code précompilé issu d'un modèle non fiable est intégré inline.
- **Produit :** handlebars >= 4.0.0 et <= 4.7.9 ; corrigé en 4.7.10.
- **Navigateurs :** parseurs HTML des navigateurs modernes ; moteur et versions spécifiques non précisés.
- **Identifiants :** CVE-2026-106444 ; GHSA-xw65-4hp5-5hc7.
- **Plateforme / source d'origine :** advisory fournisseur handlebars-lang / GitHub Security Advisory ; recoupement OSV.
- **Description non destructive :** compiler un modèle contenant uniquement un texte sentinelle et un délimiteur HTML de fermeture de `script` sans balise active ni gestionnaire d'événement. Comparer le JavaScript généré par versions vulnérable/corrigée ; dans un document HTML de laboratoire, analyser les nœuds résultants avec un parseur HTML sans exécuter de JavaScript. Vérifier que le délimiteur ne peut pas interrompre le bloc inline.
- **Intérêt corpus :** `untrusted template text -> precompile -> JavaScript string serialization -> inline HTML script-data state -> HTML parser boundary`. Régression sur la différence entre échappement JavaScript et échappement pour inclusion HTML, sans supposer qu'un fichier JS externe est affecté.
- **Statut :** à intégrer.
- **Sources :** https://github.com/handlebars-lang/handlebars.js/security/advisories/GHSA-xw65-4hp5-5hc7 ; correctif : https://github.com/handlebars-lang/handlebars.js/commit/609d1b11c833c9a3e00f56f2f34d22f425446725 ; https://osv.dev/vulnerability/GHSA-xw65-4hp5-5hc7


### 2026-10-08 — Go html/template — état de contexte incorrect entre expressions successives

- **Date de publication :** 2026-10-08.
- **Date de veille :** 2026-10-09.
- **Famille :** parser-differential, sanitizer.
- **Contexte :** le suivi de contexte de html/template n'était pas réinitialisé entre expressions successives d'un template literal JavaScript, provoquant une mauvaise reconnaissance de littéraux regex et un échappement incorrect.
- **Produit :** Go html/template avant go1.26.9 ; branche go1.27 avant go1.27.2.
- **Navigateurs :** moteurs ECMAScript avec prise en charge des template literals ; non précisés.
- **Identifiants :** CVE-2026-94448 ; GO-2026-6599.
- **Plateforme / source d'origine :** Go Vulnerability Database.
- **Description non destructive :** comparer les sorties d'un template local avec des marqueurs textuels inertes et deux expressions successives, sur versions corrigées et non corrigées, sans injection de code exécutable.
- **Intérêt corpus :** HTML template -> JS template literal -> expression boundary -> context reset -> regex tokenization -> escaping.
- **Statut :** à intégrer.
- **Sources :** https://pkg.go.dev/vuln/GO-2026-6599 ; https://go.dev/cl/839866


### 2026-09-18 — Payload CMS < 3.90.0 — contrôle SVG contourné selon l'identité et le chemin de téléversement (indexé 2026-10-07)

- **Date de publication :** 2026-09-18 (advisory primaire ; indexation secondaire 2026-10-07).
- **Date de veille :** 2026-10-09.
- **Famille :** svg, sanitizer, stored-xss, content-type, upload-path-differential.
- **Contexte :** un SVG malveillant téléversé pouvait échapper à la validation, rester stocké et être interprété lorsque le destinataire ouvrait le fichier téléchargé. Le correctif recadre l'identification des fichiers SVG/XML à partir du nom, du type MIME et de l'inspection du contenu ; il impose la validation sur les chemins de téléversement concernés, y compris la distinction entre téléversement direct client et contrôle serveur, puis durcit les en-têtes de livraison.
- **Produit :** Payload CMS < 3.90.0 ; branche 4.0.0-canary < 4.0.0-canary.34. Corrigé dans 3.90.0 et 4.0.0-canary.34.
- **Navigateurs :** non précisés ; ouverture du SVG dans un navigateur capable de rendre SVG comme document autonome, interaction requise.
- **Identifiants :** CVE-2026-105862 ; GHSA-2pwp-2369-8fg3.
- **Plateforme / source d'origine :** advisory de sécurité Payload CMS / GitHub, avec correctif et tests fournisseur.
- **Description non destructive :** utiliser un SVG statique sans script ni gestionnaire d'événement, portant uniquement un identifiant sentinelle ; comparer plusieurs chemins de téléversement et combinaisons contrôlées extension/MIME/contenu XML. Vérifier les décisions d'acceptation, la classification SVG réelle, les contrôles serveur obligatoires et les en-têtes `Content-Type`, `Content-Disposition` et CSP lors du téléchargement, sans navigation vers une ressource active.
- **Intérêt corpus :** `upload route -> client metadata/extension -> SVG/XML content identification -> sanitizer/validation -> storage adapter -> delivery headers -> browser document context`. Couvrir les chemins de téléversement multiples, plutôt que seulement le parseur SVG. **Distinct de CVE-2026-105868 déjà répertoriée**, centrée sur la livraison de documents XML/XSL : ici le sujet est la validation des SVG lors de l'entrée et sur les différents chemins de stockage.
- **Statut :** à intégrer.
- **Sources :** https://github.com/payloadcms/payload/security/advisories/GHSA-2pwp-2369-8fg3 ; correctif : https://github.com/payloadcms/payload/commit/a8c3a8e8e2680c96ec4f66f5b3854c5df6c35adf

### 2026-09-24 — Ghost < 6.65.0 — SVG non assaini dans les miniatures et sous une extension trompeuse (indexé 2026-10-07)

- **Date de publication :** 2026-09-24 (advisory primaire ; indexation secondaire 2026-10-07).
- **Date de veille :** 2026-10-09.
- **Famille :** svg, sanitizer, stored-xss, upload-content-type, extension-mismatch.
- **Contexte :** les miniatures média SVG et les images SVG téléversées avec une extension autre que SVG pouvaient être stockées sans sanitisation. Des comptes staff, y compris au niveau Contributor, pouvaient ainsi héberger du contenu actif dans l'origine du site, qui risquait d'être ouvert par d'autres membres de l'équipe.
- **Produit :** Ghost >= 4.22.0 et < 6.65.0 ; corrigé en 6.65.0.
- **Navigateurs :** non précisés ; rendu d'un SVG comme document dans l'origine du site.
- **Identifiants :** CVE-2026-105649 ; GHSA-8575-cr6v-7jh4.
- **Plateforme / source d'origine :** advisory fournisseur TryGhost / GitHub, release 6.65.0.
- **Description non destructive :** téléverser en environnement isolé un SVG ne contenant que des formes et un marqueur inerte, sous extension conforme puis extension volontairement discordante, et via le flux de miniature média ; contrôler le passage obligatoire par la validation SVG et la nature des réponses servies. Comparer contenu réel, extension, MIME déclaré et MIME servi, sans script ni événement.
- **Intérêt corpus :** `media upload/thumbnail -> filename extension vs SVG content -> conditional sanitizer -> stored asset -> same-origin delivery`. Tester tous les chemins d'import et de génération de miniatures ainsi que les discordances entre identité du fichier et extension. **Distinct de CVE-2026-105651 déjà répertoriée**, qui concerne une ressource externe non-image récupérée comme icône de bookmark.
- **Statut :** à intégrer.
- **Sources :** https://github.com/TryGhost/Ghost/security/advisories/GHSA-8575-cr6v-7jh4 ; version corrigée : https://github.com/TryGhost/Ghost/releases/tag/v6.65.0

### 2026-10-02 — Basecamp/Fizzy — pagination Turbo vers un blob Active Storage HTML de même origine (HackerOne #3943339)

- **Date de publication :** 2026-10-02 (divulgation publique ; rapport initial 2026-08-16, correction confirmée par Basecamp le 2026-08-28).
- **Date de veille :** 2026-10-09.
- **Famille :** dom-xss, parser-differential, content-type, same-origin-upload, turbo-frame, url-generation.
- **Contexte :** dans Fizzy, des paramètres HTTP non filtrés pouvaient atteindre Rails url_for pour fabriquer une URL de pagination. Un paramètre réservé à la génération d'URL pouvait modifier la destination d'une pagination chargée automatiquement dans une Turbo Frame. Le chemin secondaire aboutissait à un blob Active Storage non attaché, autorisé par une règle trop permissive ; sur le backend S3, un Content-Type HTML paramétré échappait à une comparaison exacte de types dangereux. Turbo interprétait alors la réponse comme HTML et activait les scripts du frame en héritant du nonce CSP de la page. Le fournisseur a confirmé la chaîne et sa correction.
- **Produit :** Fizzy (Basecamp/37signals), démontré sur le commit b12e4c52d8eafee19b0167dc5831138f1cfb7103 ; corrigé en production le 2026-08-28 ; Turbo Rails 2.0.23 dans le rapport. Différence de comportement S3 / Disk signalée.
- **Navigateurs :** Chrome/Chromium dans la reproduction publique ; le rôle du chargement Turbo et de la CSP dépend du frontend.
- **Identifiants :** HackerOne #3943339 ; pas de CVE indiqué.
- **Plateforme / source d'origine :** divulgation HackerOne par pirikara, confirmation et résolution par Basecamp.
- **Description non destructive :** dans une maquette locale à deux comptes fictifs, générer des liens de pagination avec un paramètre réservé remplacé par un chemin de ressource sentinelle ; contrôler la destination effective du Turbo Frame sans insérer de script. Servir un document HTML strictement inerte depuis un stockage de test avec MIME canonique et MIME paramétré, comparer le traitement du Content-Disposition, du Content-Type et de l'autorisation d'un blob non attaché. Ne créer ni jeton, ni appel intercompte, ni requête externe.
- **Intérêt corpus :** chaîne multi-frontières request params -> Rails URL generation -> automatic Turbo pagination -> Active Storage proxy authorization -> MIME exact-match -> HTML frame parser -> CSP nonce handling. Ajouter des assertions indépendantes sur allowlist des paramètres URL, propriété des blobs, canonicalisation MIME et traitement du HTML de même origine ; ne pas reproduire la phase de compromission.
- **Statut :** à intégrer.
- **Sources :** https://hackerone.com/reports/3943339

### 2026-08-31 — Vue SSR — U+000D absent de la validation des noms d'attributs dynamiques (indexé 2026-10-05)

- **Date de publication :** 2026-08-31 (advisory primaire ; indexation GitHub Advisory Database 2026-10-05).
- **Date de veille :** 2026-10-09.
- **Famille :** parser-differential, stored-xss, ssr, attribute-name, control-character.
- **Contexte :** dans @vue/server-renderer, ssrRenderAttrs échappe correctement les valeurs, mais valide les noms de clés dynamiques via une liste de caractères interdits qui omettait U+000D CARRIAGE RETURN. Le parseur HTML normalise CR en LF avant tokenisation, pouvant transformer un nom d'attribut supposé unique en plusieurs attributs distincts dans le HTML SSR. La voie client via setAttribute n'a pas la même faiblesse.
- **Produit :** @vue/server-renderer < 3.5.42 et 3.6.0-rc.0 à 3.6.0-rc.5 ; corrigé en 3.5.42 et 3.6.0-rc.6.
- **Navigateurs :** parseurs HTML conformes WHATWG (normalisation CR/LF) ; cas spécifique au SSR, non au DOM client.
- **Identifiants :** GHSA-g2v6-rqmx-r4w6 ; pas de CVE attribué.
- **Plateforme / source d'origine :** GitHub Security Advisory vuejs/core, signalement onevilx ; recoupement avec correctif et versions publiées.
- **Description non destructive :** injecter uniquement un nom de clé sentinelle de la forme 'champA' + U+000D + 'champB' avec une valeur textuelle neutre, comparer le résultat ssrRenderAttrs, les octets HTML sérialisés et la liste d'attributs du DOM reparsé ; aucun gestionnaire d'événement ni script.
- **Intérêt corpus :** pipeline untrusted object key -> SSR attribute-name validation -> HTML serialization -> CR preprocessing -> attribute tokenization. Contrôler les cinq espaces ASCII définis par HTML et distinguer la validation des clés de celle des valeurs ; comparer SSR et setAttribute.
- **Statut :** à intégrer.
- **Sources :** https://github.com/vuejs/core/security/advisories/GHSA-g2v6-rqmx-r4w6 ; https://github.com/vuejs/core/commit/a2b40db ; https://github.com/vuejs/core/releases/tag/v3.5.42

### 2026-08-25 — ProseMirror < 1.42.3 — attributs du contexte de tranche clipboard sans validation (indexé 2026-10-05)

- **Date de publication :** 2026-08-25 (advisory primaire ; indexation GitHub Advisory Database 2026-10-05).
- **Date de veille :** 2026-10-09.
- **Famille :** dom-xss, rich-text-editor, clipboard, schema-validation, context-reconstruction.
- **Contexte :** lors du collage de HTML provenant d'une source non fiable, le mécanisme de reconstruction du contexte d'une tranche ProseMirror créait des nœuds à partir d'attributs fournis par le clipboard sans appliquer les validateurs du schéma. Le correctif ajoute type.checkAttrs aux attributs du contexte avant de recréer les nœuds.
- **Produit :** prosemirror-view < 1.42.3 ; corrigé en 1.42.3.
- **Navigateurs :** navigateurs web utilisant le composant ProseMirror ; aucun moteur particulier spécifié.
- **Identifiants :** CVE-2026-104847 / GHSA-c8x8-7fp4-3x9w.
- **Plateforme / source d'origine :** advisory ProseMirror, signalement Pedro Paniago (dropn0w), correctif mainteneur.
- **Description non destructive :** coller dans un éditeur de laboratoire un fragment HTML inerte contenant des attributs sentinelles acceptés et refusés par un schéma de test ; vérifier la reconstruction du Slice, les appels de validation d'attributs et le DOM résultant. Ne pas utiliser de script, de gestionnaire d'événement ni de ressource distante.
- **Intérêt corpus :** pipeline external clipboard HTML -> ProseMirror slice context -> node recreation -> schema attribute validation -> editor DOM. Ajouter des variantes pour contextes imbriqués, attributs requis et validateurs qui rejettent, afin de vérifier que toutes les voies de création de nœuds passent par la même politique.
- **Statut :** à intégrer.
- **Sources :** https://github.com/ProseMirror/prosemirror-view/security/advisories/GHSA-c8x8-7fp4-3x9w ; https://github.com/ProseMirror/prosemirror-view/commit/2e91a612bbc1248e55b4f6061fc93fe459f977c1 ; https://github.com/advisories/GHSA-c8x8-7fp4-3x9w

### 2026-09-21 — league/commonmark <= 2.10.1 — fin de chaîne ignorée par le filtre DisallowedRawHtml (indexé 2026-09-30)

- **Date de publication :** 2026-09-21 (advisory primaire ; indexation GitHub Advisory Database 2026-09-30).
- **Date de veille :** 2026-10-09.
- **Famille :** parser-differential, stored-xss, markdown-to-html, regex-boundary, sanitizer.
- **Contexte :** l'extension DisallowedRawHtml cherchait un nom de balise interdit suivi obligatoirement d'un séparateur explicite. Le parseur de blocs Markdown acceptait au contraire un nom de balise interrompu par la fin de la chaîne/l'une des frontières de bloc ; le filtre n'échappait alors pas ce fragment, qui pouvait retrouver une structure HTML différente une fois les blocs assemblés et reparsés par le navigateur. Conditions : html_input=allow et extension DisallowedRawHtml active (GFM).
- **Produit :** league/commonmark >= 1.3.0 et <= 2.10.1 ; corrigé en 2.10.2.
- **Navigateurs :** parseurs HTML standards ; divergence entre regex du renderer Markdown et reconstruction HTML.
- **Identifiants :** GHSA-97jj-33gv-5xf9 ; pas de CVE connu.
- **Plateforme / source d'origine :** advisory thephpleague/commonmark, signalement 4n86rakam1, correctif amont.
- **Description non destructive :** construire une entrée Markdown de test dont le dernier fragment de bloc contient seulement le début d'un nom de balise interdit, sans script ni attribut actif ; comparer le classement du bloc, le résultat du filtre DisallowedRawHtml, la concaténation des blocs et le DOM final. Ajouter un contrôle où le nom est suivi d'un séparateur explicite.
- **Intérêt corpus :** pipeline Markdown partial HTML block -> regex requiring trailing character -> end-of-string omission -> block assembly -> browser HTML parse. Tester systématiquement les fins de chaîne et de bloc dans les règles regex d'interdiction, en plus des séparateurs explicites. Distinct de GHSA-f8fg-pg57-v4j8 (U+000C).
- **Statut :** à intégrer.
- **Sources :** https://github.com/thephpleague/commonmark/security/advisories/GHSA-97jj-33gv-5xf9 ; https://github.com/thephpleague/commonmark/commit/411afcc ; https://github.com/thephpleague/commonmark/releases/tag/2.10.2

### 2026-09-18 — Payload CMS < 3.90.0 — XML et feuille de style servis dans l'origine applicative (indexé 2026-10-07)

- **Date de publication :** 2026-09-18 (advisory primaire ; indexation GitHub Advisory Database 2026-10-07).
- **Date de veille :** 2026-10-09.
- **Famille :** stored-xss, xml, xslt, content-type, upload-to-browser, same-origin.
- **Contexte :** dans certaines configurations de stockage local, un XML téléversé avec une feuille de style associée pouvait être ouvert par un utilisateur connecté et conduire à du JavaScript exécuté dans l'origine de Payload. Les téléversements XML étaient acceptés par défaut. La frontière de confiance est le service de fichiers XML/XSL comme documents interprétables dans l'origine applicative.
- **Produit :** payload < 3.90.0 ; branches canary >= 4.0.0-canary.0 et < 4.0.0-canary.34 ; corrigé en 3.90.0 / 4.0.0-canary.34.
- **Navigateurs :** navigateurs prenant en charge le traitement XML et les feuilles de style dans les conditions concernées ; moteurs précis non indiqués dans l'advisory.
- **Identifiants :** CVE-2026-105868 / GHSA-9qpg-3cf8-w33x.
- **Plateforme / source d'origine :** GitHub Security Advisory payloadcms/payload, signalement Zerotistic ; release corrective.
- **Description non destructive :** téléverser dans une instance isolée un document XML avec une feuille XSL ne produisant que du texte sentinelle. Comparer l'acceptation du fichier, le type MIME, les en-têtes de réponse, l'origine et la représentation finale à l'ouverture ; refuser tout document XML/XSL qui serait interprété comme contenu actif de l'application. Aucun script ni appel réseau.
- **Intérêt corpus :** pipeline XML upload -> local storage -> same-origin serving -> stylesheet processing -> document rendering. Tester l'isolation d'origine et les politiques de livraison sur XML/XSL séparément des SVG, en particulier la différence entre affichage inline et téléchargement.
- **Statut :** à intégrer.
- **Sources :** https://github.com/payloadcms/payload/security/advisories/GHSA-9qpg-3cf8-w33x ; https://github.com/payloadcms/payload/releases/tag/v3.90.0 ; https://github.com/advisories/GHSA-9qpg-3cf8-w33x

### 2026-09-17 — Ghost < 6.64.0 — ressource externe non-image enregistrée comme icône de bookmark (indexé 2026-10-07)

- **Date de publication :** 2026-09-17 (advisory primaire ; indexation GitHub Advisory Database 2026-10-07).
- **Date de veille :** 2026-10-09.
- **Famille :** stored-xss, content-type, remote-fetch, image-metadata, same-origin-upload.
- **Contexte :** la création d'une bookmark card pouvait récupérer une ressource externe et l'enregistrer comme icône ou miniature sans garantir qu'il s'agissait d'une image. Un utilisateur staff, y compris Contributor, pouvait ainsi héberger un document HTML arbitraire dans l'origine du site Ghost. Le problème diffère d'un upload classique : la source est un fetch distant transitant par une fonctionnalité de métadonnées d'aperçu.
- **Produit :** Ghost >= 5.94.0 et < 6.64.0 ; corrigé en 6.64.0.
- **Navigateurs :** navigateurs standards lors de l'ouverture d'une ressource active de même origine ; pas de divergence moteur annoncée.
- **Identifiants :** CVE-2026-105651 / GHSA-347q-26qq-h2p6.
- **Plateforme / source d'origine :** advisory TryGhost/Ghost, signalement VinSOC Labs et chercheurs crédités, correctif amont.
- **Description non destructive :** servir depuis un hôte de laboratoire un document HTML strictement inerte annoncé comme image d'une page de test ; faire créer une bookmark card sur une instance autorisée et comparer type distant déclaré, type détecté, fichier stocké et Content-Type effectivement servi. Vérifier que le document non-image est rejeté ou isolé, sans script ni URL externe à l'environnement de test.
- **Intérêt corpus :** pipeline remote page metadata -> image URL fetch -> media storage -> same-origin file delivery -> browser document interpretation. Couvrir les importeurs d'images indirects (bookmarks, thumbnails, favicons) en plus des uploads directs, avec contrôle du type après récupération et au service.
- **Statut :** à intégrer.
- **Sources :** https://github.com/TryGhost/Ghost/security/advisories/GHSA-347q-26qq-h2p6 ; https://github.com/TryGhost/Ghost/commit/b41fe3f ; https://github.com/TryGhost/Ghost/releases/tag/v6.64.0

---

## 2026-09

### 2026-09-25 — code16/Sharp < 9.22.5 — `data-html-content` franchissant la frontière du sanitizer

- **Famille :** `stored-xss`, `sanitizer-bypass`, `data-attribute`, `editor`, `trust-boundary`
- **Contexte :** dans `SharpEditorFormField`, du contenu contrôlé portant l'attribut `data-html-content` pouvait conserver du HTML qui échappait au chemin normal de sanitisation, puis être stocké et rendu ultérieurement. Le correctif 9.22.5 réserve désormais explicitement ce comportement au mode `RAW_HTML`, qui requiert une sanitisation applicative volontaire.
- **Produit :** code16/Sharp < 9.22.5 ; corrigé en 9.22.5.
- **Navigateurs :** navigateurs web standards ; aucune divergence moteur particulière n'est nécessaire.
- **Identifiants :** CVE-2026-61825 / GHSA-vj3q-vp3g-j9c8.
- **Plateforme / source d'origine :** GitHub Security Advisory code16/Sharp, recoupé avec OSV/GitLab Advisory Database et le correctif amont.
- **Description non destructive :** utiliser un fragment d'éditeur contenant `data-html-content` et uniquement un élément sentinelle inerte. Comparer le DOM d'entrée, la sortie du sanitizer, la représentation persistée et le rendu final. Le test doit échouer si un nœud sentinelle normalement supprimé réapparaît après la frontière `data-html-content`, sans gestionnaire d'événement, script ou ressource externe.
- **Intérêt corpus :** ajouter un pipeline `rich-text DOM -> sanitizer -> privileged data-* carrier -> persistence -> render`. Tester les attributs de métadonnées qui demandent implicitement à une couche ultérieure de réinterpréter une chaîne comme HTML, ainsi que la différence entre mode HTML sûr par défaut et mode RAW explicitement opt-in.
- **Statut :** `à intégrer`
- **Sources :** https://github.com/code16/sharp/security/advisories/GHSA-vj3q-vp3g-j9c8 ; https://github.com/code16/sharp/commit/ec509a22c808a5bd9dfad6a0a85c92ce6f411e21 ; https://osv.dev/vulnerability/GHSA-vj3q-vp3g-j9c8

### 2026-09-24 — xhtml-purifier < 0.4.3 — sanitizer correct avant sérialisation, puis injection à la frontière d'attribut

- **Famille :** `sanitizer-bypass`, `serializer`, `attribute-boundary`, `representation-change`
- **Contexte :** `xhtml-purifier` purifie la structure HTML mais, avant 0.4.3, `attributeString()` concaténait directement certaines valeurs d'attribut dans une chaîne entourée de guillemets doubles sans encodage HTML final. Une valeur pourtant attachée à un attribut autorisé pouvait donc changer la structure du HTML seulement au moment de la sérialisation.
- **Produit :** npm `xhtml-purifier` < 0.4.3 ; corrigé en 0.4.3.
- **Navigateurs :** navigateurs HTML standards ; la faiblesse se produit avant le parsing navigateur et ne dépend pas d'un moteur particulier.
- **Identifiants :** CVE-2026-61784 / GHSA-j8r4-32c5-33rc.
- **Plateforme / source d'origine :** GitHub Security Advisory / GitHub CNA, recoupé avec OSV, le commit correctif et la release 0.4.3.
- **Description non destructive :** placer dans un attribut autorisé une valeur sentinelle contenant un délimiteur de guillemet suivi uniquement d'un attribut neutre. Comparer le modèle purifié avant sérialisation, la chaîne HTML produite puis le DOM reparsé. Le test doit signaler toute création d'un second attribut sans employer d'événement, de script ni d'URL active.
- **Intérêt corpus :** ajouter un pipeline `parse -> sanitize DOM/model -> serialize attributes -> browser reparse` et distinguer explicitement sécurité du modèle interne et sécurité de la représentation sérialisée. Couvrir `class`, `style`, `title`, `alt`, `src` et `href` avec délimiteurs sentinelles, ainsi que les variantes de guillemets et d'encodage.
- **Statut :** `à intégrer`
- **Sources :** https://github.com/cstigler/node-xhtml-purifier/security/advisories/GHSA-j8r4-32c5-33rc ; https://github.com/cstigler/node-xhtml-purifier/commit/21d461ad23e7bc9b3073693d5b51b9b8662044d3 ; https://osv.dev/vulnerability/GHSA-j8r4-32c5-33rc


### 2026-09-11 — Dobase < 2026.06.03 — échappement serveur annulé par `dataset` puis second parsing via `innerHTML`

- **Famille :** `stored-xss`, `dom-xss`, `representation-change`, `dataset`, `innerhtml`, `double-parse`
- **Contexte :** le nom persistant d'un fichier est correctement échappé par ERB lorsqu'il est sérialisé dans un attribut `data-name`. Le navigateur décode ensuite les entités HTML lors de la construction du DOM ; une lecture via `el.dataset.name` récupère donc la valeur textuelle décodée. Cette valeur est finalement interpolée sans nouvel échappement dans deux écritures `innerHTML` du contrôleur Stimulus de la galerie publique, créant un second parsing HTML qui annule la protection appliquée au premier contexte.
- **Produit :** Dobase <= 2026.05.29 ; corrigé en 2026.06.03.
- **Navigateurs :** navigateurs web standards ; la famille repose sur le comportement normal de décodage des attributs HTML par le DOM puis sur un second parsing par `innerHTML`, sans divergence moteur spécifique.
- **Identifiants :** CVE-2026-54165 / GHSA-m95v-4xq6-grhg.
- **Plateforme / source d'origine :** GitHub Security Advisory `smgdkngt/dobase`, publié initialement le 3 juin 2026 et nouvellement indexé comme CVE le 11 septembre 2026 ; recoupé avec le code vulnérable et la version corrigée documentés dans l'advisory primaire.
- **Description non destructive :** utiliser comme nom de fichier une sentinelle contenant uniquement des délimiteurs HTML inoffensifs destinés à produire un nœud neutre. Comparer quatre états : HTML serveur avec entités échappées dans `data-name`, valeur obtenue par `getAttribute`, valeur obtenue par `dataset.name`, puis DOM après le chemin de rendu de la lightbox. Le test doit échouer si la sentinelle, initialement protégée dans l'attribut, devient un nouveau nœud lors de la seconde interprétation ; ne pas employer de gestionnaire d'événement, de script ou de ressource externe.
- **Intérêt corpus :** ajouter un pipeline `untrusted string -> server attribute escaping -> HTML parse/entity decode -> dataset read -> template interpolation -> innerHTML reparse`. Cette famille permet de détecter les protections contextuelles valides à une première frontière mais rendues caduques lorsque la donnée est extraite du DOM puis réutilisée dans un sink de parsing. Généraliser aux attributs `data-*`, aux propriétés DOM qui renvoient des valeurs décodées et aux chaînes transférées d'un contexte attribut vers un contexte HTML.
- **Statut :** `à intégrer`
- **Sources :** https://github.com/smgdkngt/dobase/security/advisories/GHSA-m95v-4xq6-grhg ; https://www.cve.org/CVERecord?id=CVE-2026-54165

### 2026-09-07 — JetBrains YouTrack < 2026.2.18634 — nom d'assigné persisté interprété comme template AngularJS

- **Famille :** `stored-xss`, `client-template-injection`, `angularjs`, `data-to-template`, `secondary-renderer`
- **Contexte :** un nom d'assigné contrôlable et persisté pouvait atteindre une surface de rendu AngularJS où la donnée était interprétée comme contenu de template plutôt que comme texte inerte, conduisant à une XSS stockée. Le point distinctif n'est donc pas une simple insertion HTML : une valeur métier supposée textuelle traverse une frontière `data -> client-side template expression`.
- **Produit :** JetBrains YouTrack < 2026.2.18634 ; corrigé à partir de 2026.2.18634.
- **Navigateurs :** navigateurs web standards exécutant le frontend AngularJS de YouTrack ; aucune divergence de moteur spécifique n'est indiquée par le bulletin public.
- **Identifiants :** CVE-2026-86484.
- **Plateforme / source d'origine :** JetBrains CNA / bulletin « Fixed security issues », recoupé avec l'enregistrement CVE publié le 7 septembre 2026.
- **Description non destructive :** dans une instance de test autorisée, donner à un objet représentant l'assigné une valeur sentinelle contenant uniquement une expression AngularJS inoffensive produisant un texte fixe, puis vérifier séparément la valeur persistée, le texte injecté dans le template et le DOM final. Le test doit échouer dès que la sentinelle est évaluée comme expression au lieu d'être rendue littéralement ; ne pas appeler de fonction, d'API navigateur ou de ressource externe.
- **Intérêt corpus :** ajouter une famille `persistent business field -> AngularJS template compilation/interpolation -> DOM`, distincte des sinks HTML classiques. Tester les champs de nom/libellé supposés textuels lorsqu'ils sont réutilisés dans des templates côté client, et comparer trois états : valeur brute, source de template générée, DOM après compilation. Ajouter une variante de contrôle où les délimiteurs de template doivent rester visibles comme texte, ce qui permet de détecter une régression sans JavaScript actif.
- **Statut :** `à intégrer`
- **Sources :** https://www.jetbrains.com/privacy-security/issues-fixed/ ; https://www.cve.org/CVERecord?id=CVE-2026-86484

### 2026-09-07 — MISP <= 2.5.45 — divergence de parsing d'URL PHP / navigateur dans les widgets Dashboard

- **Famille :** `stored-xss`, `parser-differential`, `url-normalization`, `href`, `dashboard-widget`
- **Contexte :** l'URL d'un Button widget est une configuration persistée contrôlable par un utilisateur. L'ancienne validation acceptait une URL si elle paraissait relative ou si le hostname retourné côté PHP correspondait à l'hôte MISP, sans rejeter certaines formes que le parseur WHATWG du navigateur normalise différemment. Le correctif amont mentionne explicitement les schémas dangereux et les formes contenant des antislashs qui pouvaient atteindre le `href` rendu.
- **Produit :** MISP <= 2.5.45 ; correctif amont dans le commit `adf704e949e6212e1bd22b2af9d124dc6578a399`.
- **Navigateurs :** navigateurs web modernes appliquant les règles de parsing/normalisation d'URL WHATWG ; aucune divergence moteur particulière n'est requise pour la famille de test.
- **Identifiants :** CVE-2026-86440 / GHSA-m9p6-76x3-7vxp.
- **Plateforme / source d'origine :** MISP / CIRCL, signalé par Scottish Government - National Cyber Team ; recoupé avec le commit correctif amont.
- **Description non destructive :** utiliser uniquement des URL sentinelles inertes vers un domaine réservé ou inexistant et comparer quatre états : chaîne brute enregistrée, résultat du parseur URL côté serveur, valeur exacte émise dans `href`, puis URL normalisée par le navigateur. Inclure des variantes avec séparateurs et antislashs sans schéma actif, et considérer le test en échec dès que le navigateur aboutit à une origine ou une structure différente de celle autorisée côté serveur.
- **Intérêt corpus :** ajouter un pipeline `stored URL config -> server-side URL parser/allowlist -> HTML href serialization -> WHATWG browser URL parser`. Couvrir la normalisation des antislashs, caractères de contrôle, formes protocol-relative, différences d'autorité et validation d'origine. Tester aussi la défense en profondeur : validation au handler du widget puis à nouveau au renderer, afin qu'une valeur dangereuse ne puisse pas être réintroduite par un consommateur secondaire.
- **Statut :** `à intégrer`
- **Sources :** https://github.com/MISP/MISP/commit/adf704e949e6212e1bd22b2af9d124dc6578a399 ; https://www.cve.org/CVERecord?id=CVE-2026-86440 ; https://github.com/advisories/GHSA-m9p6-76x3-7vxp

### 2026-09-03 — MapLibre GL JS < 6.4.1 — suppression d'attributs pendant l'itération d'une `NamedNodeMap` live

- **Famille :** `dom-xss`, `sanitizer-bypass`, `live-collection`, `mutation-during-iteration`, `innerhtml`
- **Contexte :** `DOM.sanitize()` parcourt `elem.attributes`, une collection DOM `NamedNodeMap` vivante, tandis que la routine de nettoyage retire des attributs de cette même collection. La suppression décale immédiatement les indices ; lorsque plusieurs attributs à retirer sont adjacents, l'élément suivant peut être sauté et survivre au nettoyage avant insertion via `innerHTML` dans le contrôle d'attribution de la carte.
- **Produit :** MapLibre GL JS < 6.4.1 ; corrigé en 6.4.1.
- **Navigateurs :** navigateurs web standards implémentant les collections DOM vivantes ; le défaut se situe dans l'algorithme de sanitisation côté bibliothèque plutôt que dans une divergence spécifique de moteur.
- **Identifiants :** CVE-2026-85061 / GHSA-jrc7-96c5-q579.
- **Plateforme / source d'origine :** GitHub Security Advisory MapLibre / CVE assigné par GitHub, recoupé avec le correctif, la pull request et la release 6.4.1.
- **Description non destructive :** construire un élément de test comportant plusieurs attributs sentinelles adjacents classés comme interdits par le sanitizer, mais dont les valeurs ne déclenchent aucune action. Comparer la liste statique initiale, la collection `attributes` pendant les suppressions et le DOM obtenu après sanitisation. Le test doit échouer dès qu'un attribut adjacent censé être retiré subsiste, sans utiliser de JavaScript exécutable.
- **Intérêt corpus :** ajouter une famille `live DOM collection -> mutation during indexed iteration -> skipped adjacent node/attribute -> HTML sink`. Généraliser le test aux `NamedNodeMap`, `HTMLCollection` et `NodeList` vivantes lorsqu'une boucle supprime ou déplace les éléments qu'elle parcourt. Vérifier particulièrement les séquences de 2, 3 et N éléments interdits consécutifs, ainsi que la différence entre copie statique préalable et itération directe sur une collection vivante.
- **Statut :** `à intégrer`
- **Sources :** https://github.com/maplibre/maplibre-gl-js/security/advisories/GHSA-jrc7-96c5-q579 ; https://github.com/maplibre/maplibre-gl-js/pull/8189 ; https://github.com/maplibre/maplibre-gl-js/commit/1da69f3cd913a39fa948708e01478663bf48bc27 ; https://github.com/maplibre/maplibre-gl-js/releases/tag/v6.4.1 ; https://www.cve.org/CVERecord?id=CVE-2026-85061

### 2026-09-02 — DiceBear < 9.4.3 — options supposées numériques interpolées sans échappement dans du SVG

- **Famille :** `svg`, `attribute-boundary`, `type-confusion`, `runtime-validation`, `library-output`
- **Contexte :** certaines options exposées comme numériques par les types TypeScript étaient interpolées directement dans des attributs SVG sans échappement XML systématique. Un appelant JavaScript peut néanmoins fournir une chaîne à l'exécution, créant un différentiel entre le contrat statique attendu et la valeur réellement sérialisée.
- **Produit :** `@dicebear/core` et `@dicebear/initials` < 9.4.3 ; corrigés en 9.4.3.
- **Navigateurs :** navigateurs web standards lorsque le SVG généré est inséré inline ou ouvert comme document SVG ; l'impact dépend du contexte de consommation du SVG produit.
- **Identifiants :** CVE-2026-68921 / GHSA-gcr2-9v8m-gq45.
- **Plateforme / source d'origine :** GitHub Security Advisory DiceBear, recoupé avec le commit correctif et la release 9.4.3.
- **Description non destructive :** appeler le générateur dans un environnement de test avec des chaînes sentinelles contenant uniquement des délimiteurs XML inoffensifs à la place d'options normalement numériques, puis comparer la valeur d'option reçue, la chaîne SVG sérialisée et le DOM SVG reparsé. Le test doit signaler toute création d'un nouvel attribut ou nœud, sans introduire de gestionnaire d'événement, de script ou d'URL active.
- **Intérêt corpus :** ajouter une famille `static type says scalar -> runtime accepts string -> direct interpolation -> SVG parse`. Couvrir les options numériques, booléennes ou enum supposées sûres par contrat de type mais non validées au runtime, et tester systématiquement la frontière `library string output -> inline SVG / image/svg+xml document`.
- **Statut :** `à intégrer`
- **Sources :** https://github.com/dicebear/dicebear/security/advisories/GHSA-gcr2-9v8m-gq45 ; https://github.com/dicebear/dicebear/commit/922946d738c4e77ab6c412e27ede75941fec4b59 ; https://github.com/dicebear/dicebear/releases/tag/v9.4.3 ; https://www.cve.org/CVERecord?id=CVE-2026-68921

### 2026-09-02 — BookStack < 26.05.4 — contenu non-image stocké puis servi via une route d'image

- **Famille :** `stored-xss`, `svg`, `content-type`, `upload-to-browser`, `trust-boundary`
- **Contexte :** une route de dessin pouvait conduire au stockage d'un contenu qui n'était pas réellement une image, puis la route de lecture de la galerie le diffusait sans vérifier que le type détecté restait `image/*`. Le correctif centralise le streaming via `DownloadResponseFactory` et refuse les réponses dont le `Content-Type` calculé n'est pas une image.
- **Produit :** BookStack < 26.05.4 ; corrigé en 26.05.4.
- **Navigateurs :** navigateurs web standards ; le risque apparaît lorsqu'une ressource stockée est naviguée/rendue comme contenu actif dans l'origine de l'application.
- **Identifiants :** CVE-2026-84695 / GHSA-r46q-wv4x-rj72.
- **Plateforme / source d'origine :** BookStack Security Release v26.05.4 et commit correctif `ac0348a`, recoupés avec l'advisory GitHub/NVD publié le 2 septembre.
- **Description non destructive :** dans une instance locale, faire passer par le chemin de stockage concerné un contenu sentinelle non-image sans script, puis demander la route de lecture de la galerie et vérifier que la réponse est rejetée au lieu d'être rendue comme document. Comparer extension/nom déclaré, type détecté et `Content-Type` effectivement servi.
- **Intérêt corpus :** ajouter un pipeline `upload/drawing representation -> storage -> gallery stream -> content sniff/type decision -> browser navigation`, et tester séparément validation à l'upload et validation au moment du service. Cette famille couvre les situations où une première couche considère une ressource comme « image » alors qu'une route secondaire la sert avec une sémantique différente.
- **Statut :** `à intégrer`
- **Sources :** https://www.bookstackapp.com/blog/bookstack-release-v26-05-4/ ; https://github.com/BookStackApp/BookStack/commit/ac0348a79f3ddd004ca87703948cb9c7d19a420a ; https://github.com/advisories/GHSA-r46q-wv4x-rj72 ; https://www.cve.org/CVERecord?id=CVE-2026-84695

### 2026-09-01 — enshrined/svg-sanitize <= 0.22.0 — collision sémantique entité DTD XML / référence nommée HTML5

- **Famille :** `stored-xss`, `svg`, `sanitizer-bypass`, `parser-differential`, `xml-to-html`, `representation-change`
- **Contexte :** le sanitizer valide un attribut `href` après résolution d'une entité DTD dans le contexte XML, puis `saveXML()` peut conserver la référence d'entité dans la sortie tout en supprimant le `DOCTYPE`. Lorsque ce SVG assaini est ensuite inséré inline dans une page HTML, le navigateur réinterprète la même référence selon les règles des références de caractères nommées HTML5, ce qui peut produire une valeur d'URL différente de celle réellement validée.
- **Produit :** enshrined/svg-sanitize <= 0.22.0 ; corrigé en 1.0.0 d'après l'advisory primaire.
- **Navigateurs :** exécution confirmée avec Chrome 148 dans l'advisory ; le cas nécessite un SVG rendu inline dans du HTML. Un rendu via `<img src="...svg">` n'est pas affecté par la même mécanique car le document reste parsé comme XML.
- **Identifiants :** GHSA-9rjx-3jch-6vjf ; aucun CVE attribué au moment de la publication.
- **Plateforme / source d'origine :** GitHub Security Advisory darylldoyle/svg-sanitizer, signalé par ExPatch Security Research / Denis Rostilov.
- **Description non destructive :** construire un SVG de test avec une entité DTD dont le nom entre en collision avec une référence de caractère nommée HTML5, mais faire porter l'attribut cible vers une URL sentinelle non active. Comparer trois représentations : valeur vue par le parseur XML pendant la sanitisation, chaîne sérialisée après `saveXML()`, puis valeur effectivement reconstruite dans le DOM HTML après insertion inline. Le test doit uniquement détecter le différentiel de valeur et ne jamais employer de JavaScript exécutable.
- **Intérêt corpus :** ajouter un pipeline `XML parse/entity resolution -> sanitizer validation -> XML serialization/DOCTYPE removal -> HTML5 named-reference resolution -> URL normalization`. Cette famille couvre une classe de bugs où la protection valide une représentation sémantique différente de celle finalement consommée. Tester en priorité les références nommées produisant des caractères d'espacement/contrôle ignorés ou normalisés par les parseurs d'URL, ainsi que la différence `inline SVG` versus ressource SVG externe.
- **Statut :** `à intégrer`
- **Sources :** https://github.com/darylldoyle/svg-sanitizer/security/advisories/GHSA-9rjx-3jch-6vjf ; https://github.com/darylldoyle/svg-sanitizer/security/advisories

### 2026-09-01 — league/commonmark < 2.9.1 — filtre `on*` contourné par U+000C FORM FEED

- **Famille :** `stored-xss`, `parser-differential`, `control-character`, `markdown-to-html`, `sanitizer-bypass`
- **Contexte :** dans `AttributesExtension`, un caractère U+000C FORM FEED placé avant un nom d'attribut empêche les comparaisons de sécurité de reconnaître correctement les attributs commençant par `on` et peut également perturber le contrôle des liens non sûrs. Le caractère reste présent lors du filtrage côté PHP mais est ensuite traité comme un séparateur/whitespace pertinent par le parseur HTML du navigateur.
- **Produit :** league/commonmark >= 2.7.0 et < 2.9.1 ; corrigé en 2.9.1.
- **Navigateurs :** navigateurs HTML standards ; l'intérêt vient de la différence de normalisation entre le filtre applicatif et le parseur HTML.
- **Identifiants :** GHSA-f8fg-pg57-v4j8.
- **Plateforme / source d'origine :** GitHub Security Advisory thephpleague/commonmark, recoupé avec OSV et la release 2.9.1.
- **Description non destructive :** dans un convertisseur Markdown de test utilisant `AttributesExtension`, préfixer uniquement un attribut sentinelle inoffensif par U+000C et comparer la chaîne HTML produite avec le DOM réellement construit par le navigateur. Le test doit signaler toute différence de nom/normalisation d'attribut sans exécuter de JavaScript ni utiliser de schéma d'URL actif.
- **Intérêt corpus :** ajouter une famille `filter normalization -> serializer -> browser parser normalization` couvrant les caractères de contrôle ASCII, en particulier U+000C. Vérifier séparément les noms d'attributs et les valeurs d'URL, car la même divergence peut affecter plusieurs garde-fous. Ce cas est particulièrement utile pour tester les correctifs de blocklist/allowlist après sérialisation et les écarts entre fonctions de trimming côté serveur et définition HTML des espaces.
- **Statut :** `à intégrer`
- **Sources :** https://github.com/thephpleague/commonmark/security/advisories/GHSA-f8fg-pg57-v4j8 ; https://osv.dev/vulnerability/GHSA-f8fg-pg57-v4j8 ; https://github.com/thephpleague/commonmark/releases/tag/2.9.1

### 2026-09-01 — WPBakery Page Builder <= 8.7.4 — sanitisation avant décodage Base64 puis rendu brut

- **Famille :** `stored-xss`, `representation-change`, `decode-after-sanitize`, `wordpress`, `shortcode`
- **Contexte :** le paramètre `data` du shortcode de HTML brut est sauvegardé sous forme Base64. La sanitisation `wp_kses_post()` intervient alors que le contenu actif est encore représenté comme texte alphanumérique, puis le template `vc_raw_html` décode la valeur au moment du rendu et l'émet sans échappement contextuel suffisant.
- **Produit :** WPBakery Page Builder <= 8.7.4.
- **Navigateurs :** navigateurs web standards ; la faiblesse est dans l'ordre des transformations côté application.
- **Identifiants :** CVE-2026-15101.
- **Plateforme / source d'origine :** Wordfence CNA / WordPress plugin source, recoupé avec l'enregistrement CVE publié le 1er septembre 2026.
- **Description non destructive :** dans une installation de test, encoder en Base64 uniquement un fragment HTML sentinelle inoffensif, le faire passer par le chemin de sauvegarde concerné, puis vérifier après décodage si le fragment est réinterprété comme DOM plutôt que comme texte. Ne pas inclure de gestionnaire d'événement, d'URL active ou de JavaScript.
- **Intérêt corpus :** ajouter un pipeline `encode -> sanitize encoded representation -> persist -> decode -> raw render` et sa variante inverse `decode -> sanitize -> render`. Ce cas permet de détecter les protections appliquées à une représentation qui n'est pas celle finalement interprétée par le navigateur et généralise au-delà de Base64 vers URL encoding, entités, compression ou autres transformations tardives.
- **Statut :** `à intégrer`
- **Sources :** https://www.wordfence.com/threat-intel/vulnerabilities/id/b61ced52-30a2-407a-8659-1ae4a4d99aab ; https://www.cve.org/CVERecord?id=CVE-2026-15101 ; https://plugins.trac.wordpress.org/browser/js_composer/trunk/include/templates/shortcodes/vc_raw_html.php#L30

## 2026-08

### 2026-08-31 — Helix Ultimate < 2.2.10 — configuration MegaMenu JSON persistée puis rendue dans plusieurs contextes

- **Famille :** `stored-xss`, `json-to-html`, `contextual-escaping`, `cms`, `multi-sink`
- **Contexte :** des valeurs de configuration de colonnes et d'éléments du MegaMenu sont persistées dans le JSON de layout puis réutilisées dans le rendu. Les versions antérieures à 2.2.10 n'appliquaient pas un filtrage et un échappement contextuel complets sur ces valeurs ; la release 2.2.10 durcit également plusieurs surfaces voisines, notamment les embeds vidéo/audio, les handlers de partage social et certains attributs de titre.
- **Produit :** JoomShaper Helix Ultimate < 2.2.10 ; version 2.2.10 publiée le 27 août 2026 avec les correctifs, CVE/GHSA publiés le 31 août 2026.
- **Navigateurs :** navigateurs web standards ; aucune divergence moteur spécifique n'est nécessaire.
- **Identifiants :** CVE-2026-78077 / GHSA-v6p2-jx9w-8967.
- **Plateforme / source d'origine :** Joomla CNA / GitHub Advisory Database, recoupé avec les notes de version officielles JoomShaper 2.2.10.
- **Description non destructive :** dans une instance Joomla de test autorisée, enregistrer dans les champs de configuration MegaMenu uniquement des marqueurs HTML neutres et vérifier, pour chaque surface de rendu, si la valeur reste du texte ou devient un nœud DOM. Ne pas exécuter de JavaScript, ne pas utiliser de données de session et ne pas combiner avec les faiblesses d'autorisation publiées séparément.
- **Intérêt corpus :** ajouter une matrice `persistent JSON config -> renderer/context`, en couvrant texte, attribut, URL/identifiant d'embed et handlers générés. Le cas est utile pour détecter les corrections partielles où une validation à l'entrée paraît suffisante mais où une même valeur est réinterprétée dans plusieurs contextes nécessitant des encodeurs différents. Ajouter également un contrôle de régression sur le couple `InputFilter -> contextual output encoding` plutôt qu'une simple blocklist de chaînes.
- **Statut :** `à intégrer`
- **Sources :** https://github.com/advisories/GHSA-v6p2-jx9w-8967 ; https://www.cve.org/CVERecord?id=CVE-2026-78077 ; https://www.joomshaper.com/downloads/template/helixultimate/

### 2026-08-30 — Readest < 0.11.16 — `iframe srcdoc` survivant à la sanitisation EPUB dans un shell Tauri

- **Famille :** `dom-xss`, `sanitizer-bypass`, `srcdoc`, `desktop`, `tauri`
- **Contexte :** le contenu HTML des chapitres EPUB passe par DOMPurify, mais la configuration concernée interdisait principalement `script` sans bloquer `iframe`/`object`/`embed` ni l'attribut `srcdoc`. Un document imbriqué pouvait donc conserver une interprétation HTML active après sanitisation.
- **Produit :** Readest < 0.11.16 ; corrigé en 0.11.16.
- **Navigateurs :** moteur WebView embarqué par l'application desktop Tauri sous Windows, macOS et Linux ; le point important est la frontière entre contenu EPUB non fiable et contexte applicatif.
- **Identifiants :** CVE-2026-82642 / GHSA-p4x7-pf2c-xrvj.
- **Plateforme / source d'origine :** JFrog Security Research / GitHub Security Advisory Readest, avec correctif et release publics.
- **Description non destructive :** dans une copie de test locale d'un EPUB, placer uniquement un marqueur visuel neutre dans un document `srcdoc` et vérifier s'il apparaît après le pipeline de sanitisation et rendu. Ne pas invoquer d'IPC Tauri, de commande système, d'accès fichier ou de lecture de secrets.
- **Intérêt corpus :** ajouter un pipeline `untrusted EPUB HTML -> DOMPurify config -> iframe/srcdoc nested document -> desktop WebView`, en vérifiant séparément les listes `FORBID_TAGS` et `FORBID_ATTR`. Ce cas est particulièrement utile pour détecter les sanitizers qui raisonnent sur le DOM parent mais laissent un second document HTML opaque dans un attribut.
- **Statut :** `à intégrer`
- **Sources :** https://github.com/readest/readest/security/advisories/GHSA-p4x7-pf2c-xrvj ; https://github.com/readest/readest/pull/4762 ; https://github.com/readest/readest/commit/005aa2d6157a34049bf45641c06861d606a85edb ; https://github.com/readest/readest/releases/tag/v0.11.16 ; https://www.cve.org/CVERecord?id=CVE-2026-82642

### 2026-08-30 — SiYuan < 3.8.1 — métadonnées de blocs non échappées dans hints, backlinks et breadcrumbs

- **Famille :** `stored-xss`, `metadata-to-dom`, `multi-sink`, `knowledge-base`
- **Contexte :** des champs persistants de bloc tels que nom, alias et mémo sont réutilisés dans plusieurs surfaces de rendu — hints, backlinks et breadcrumbs — sans échappement suffisant.
- **Produit :** SiYuan < 3.8.1 ; 3.8.1 indiqué comme non affecté dans les données CVE publiées.
- **Navigateurs :** contexte de rendu web/desktop de SiYuan ; aucune divergence moteur particulière n'est nécessaire d'après les advisories publics.
- **Identifiants :** CVE-2026-82654 / GHSA-hf87-qh3j-3p88.
- **Plateforme / source d'origine :** GitHub Security Advisory SiYuan, recoupé avec l'enregistrement CVE/VulnCheck publié le 30 août 2026.
- **Description non destructive :** créer dans un espace de test un bloc dont le nom, l'alias ou le mémo contient seulement un marqueur HTML neutre, puis ouvrir les vues qui réutilisent cette métadonnée et relever où le marqueur devient un nœud DOM plutôt qu'un texte échappé. Ne pas exécuter de JavaScript ni accéder aux données d'autres utilisateurs.
- **Intérêt corpus :** ajouter une famille `persistent metadata -> multiple secondary renderers`, avec matrice `field × sink` couvrant nom/alias/mémo et hint/backlink/breadcrumb. Cette famille permet de détecter les corrections partielles où le rendu principal est sécurisé mais une vue secondaire conserve un sink HTML.
- **Statut :** `à intégrer`
- **Sources :** https://github.com/siyuan-note/siyuan/security/advisories/GHSA-hf87-qh3j-3p88 ; https://www.vulncheck.com/advisories/siyuan-before-3.8.1-stored-xss-via-block-name ; https://www.cve.org/CVERecord?id=CVE-2026-82654

### 2026-08-29 — Formwork — source `Referer` persistée puis rendue dans les statistiques admin

- **Famille :** `stored-xss`, `http-header`, `analytics`, `admin-ui`, `trust-boundary`
- **Contexte :** le suivi des visites extrait l'hôte de l'en-tête HTTP `Referer`, le stocke comme source de trafic puis l'affiche dans le panneau Statistics sans neutralisation suffisante.
- **Produit :** Formwork. Le GHSA primaire indique 2.0.0–2.3.10 affectées et 2.3.11 corrigée ; le CVE-2026-82451 publié le 29 août indique pour sa part des versions affectées jusqu'à 2.3.14. Cette divergence de métadonnées doit être conservée dans le corpus plutôt que résolue par supposition.
- **Navigateurs :** navigateurs web standards ; aucun moteur particulier n'est requis par l'advisory.
- **Identifiants :** CVE-2026-82451 / GHSA-hpgc-57cm-66pc.
- **Plateforme / source d'origine :** GitHub Security Advisory getformwork/formwork, complété par le CVE publié le 29 août 2026.
- **Description non destructive :** dans une instance de test autorisée, enregistrer une valeur de `Referer` contenant uniquement un marqueur HTML neutre, puis vérifier si la valeur est persistée et réinterprétée comme balisage lors de l'ouverture du panneau Statistics. Ne pas utiliser de JavaScript actif, de collecte de session ni d'action privilégiée.
- **Intérêt corpus :** ajouter une chaîne `HTTP metadata -> analytics persistence -> privileged HTML sink`. Ce cas est utile pour vérifier que les journaux, statistiques et données de télémétrie ne sont jamais considérés comme fiables simplement parce qu'ils proviennent de métadonnées HTTP.
- **Statut :** `à intégrer`
- **Sources :** https://github.com/getformwork/formwork/security/advisories/GHSA-hpgc-57cm-66pc ; https://www.cve.org/CVERecord?id=CVE-2026-82451 ; https://vulnerability.circl.lu/vuln/cve-2026-82451

### 2026-08-28 — PrivateBin <= 2.0.4 — type MIME contrôlé et `blob:` same-origin dans le lien de téléchargement

- **Famille :** `stored-xss`, `blob-url`, `mime-confusion`, `sanitizer-gap`, `csp-dependent`
- **Contexte :** une pièce jointe déchiffrée côté client fournit un type MIME contrôlé par l'entrée. Le lien de téléchargement peut pointer vers un `blob:` non assaini tandis que la branche de sanitisation ne traite que certains aperçus SVG.
- **Produit :** PrivateBin <= 2.0.4 ; corrigé en 2.0.5.
- **Navigateurs :** comportement confirmé avec Chromium dans l'advisory ; le risque repose plus généralement sur le rendu d'un `blob:` actif dans l'origine de l'application.
- **Identifiants :** CVE-2026-55696 / GHSA-f2xf-7x3g-4272.
- **Plateforme / source d'origine :** advisory GitHub PrivateBin ; publication dans la GitHub Advisory Database et CVE le 28 août 2026.
- **Description non destructive :** sur une instance de test avec upload activé, générer une pièce jointe inoffensive déclarée avec plusieurs types MIME et vérifier si l'action « ouvrir dans un nouvel onglet » produit un document `blob:` rendu dans l'origine applicative. Utiliser uniquement un marqueur visuel local et ne lire ni cookies, ni stockage local, ni ressources same-origin.
- **Intérêt corpus :** ajouter une chaîne `attacker-controlled MIME -> Blob(Content-Type) -> download href -> new-tab navigation -> origin inheritance`, en distinguant le blob utilisé pour l'aperçu de celui utilisé pour le téléchargement. Tester également l'effet d'une CSP recommandée, affaiblie ou absente.
- **Statut :** `à intégrer`
- **Sources :** https://github.com/PrivateBin/PrivateBin/security/advisories/GHSA-f2xf-7x3g-4272 ; https://github.com/PrivateBin/PrivateBin/releases/tag/2.0.5 ; https://www.cve.org/CVERecord?id=CVE-2026-55696

### 2026-08-27 — LiteSpeed Cache <= 7.7 — transformation regex d'attributs `<img>` créant une XSS stockée

- **Famille :** `stored-xss`, `html-rewrite`, `regex-parser`, `attribute-boundary`, `wordpress`
- **Contexte :** lorsque « Lazy Load Images » et « Add Missing Sizes » sont activés, une expression régulière utilisée pour retirer/réécrire les attributs `width` et `height` peut transformer des attributs d'image contrôlés par un auteur en balisage actif lors du traitement de la page.
- **Produit :** LiteSpeed Cache for WordPress <= 7.7 ; corrigé en 7.8.
- **Navigateurs :** navigateurs web standards ; la faiblesse est dans la transformation serveur du HTML.
- **Identifiants :** CVE-2026-3129.
- **Plateforme / source d'origine :** LiteSpeed Technologies, signalement Wordfence ; bulletin fournisseur publié le 27 août 2026 et CVE publié le 28 août 2026.
- **Description non destructive :** dans un site de test avec les deux options concernées activées, fournir une balise `<img>` contenant uniquement des valeurs sentinelles autour de `width`/`height`, puis comparer le HTML avant et après la réécriture. Le test doit détecter l'apparition inattendue d'une nouvelle frontière d'attribut ou d'un nouveau nœud sans exécuter de script.
- **Intérêt corpus :** ajouter des cas `HTML input -> regex attribute rewrite -> reparsed HTML`, avec variations de guillemets, ordre des attributs et valeurs limites. Cette famille complète les tests de parser differential en ciblant les transformations textuelles qui précèdent le parsing navigateur.
- **Statut :** `à intégrer`
- **Sources :** https://blog.litespeedtech.com/2026/08/27/security-update-for-lscwp-cve-2026-3129/ ; https://www.cve.org/CVERecord?id=CVE-2026-3129 ; https://vulnerability.circl.lu/vuln/cve-2026-3129

### 2026-08-28 — Pocket Android <= 8.33.0.0 — HTML externe injecté dans une WebView avec pont natif

- **Famille :** `webview-xss`, `dom-xss`, `native-bridge`, `mobile`
- **Contexte :** la fonction « Save to Pocket » charge du HTML externe dans le DOM d'une WebView ; du JavaScript exécuté dans ce contexte peut atteindre des méthodes de pont natif et modifier l'état de l'application.
- **Produit :** Pocket Android <= 8.33.0.0.
- **Navigateurs :** Android WebView / moteur Chromium embarqué.
- **Identifiants :** CVE-2026-82090.
- **Plateforme / source d'origine :** publication CVE/MITRE du 28 août 2026, avec description technique publique référencée sur GitHub.
- **Description non destructive :** tester uniquement qu'un fragment HTML externe comportant un marqueur neutre est interprété comme contenu actif dans la WebView et qu'une interface JavaScript exposée est visible depuis ce contexte, sans invoquer de méthode modifiant des données ou l'état applicatif.
- **Intérêt corpus :** ajouter une classe `external HTML -> WebView DOM -> JS bridge exposure` distincte des XSS navigateur classiques. Vérifier séparément la sanitisation du HTML, l'origine du contenu, l'activation de JavaScript et l'exposition des interfaces natives.
- **Statut :** `à intégrer`
- **Sources :** https://www.cve.org/CVERecord?id=CVE-2026-82090 ; https://vulnerability.circl.lu/vuln/cve-2026-82090 ; https://github.com/FUNFACTOR1/pocket-android-xss-0click-cve

### 2026-08-28 — wallabag Android <= 2.6.0 — données API rendues directement dans une WebView

- **Famille :** `webview-xss`, `stored-xss`, `api-to-dom`, `mobile`
- **Contexte :** des données d'entrées récupérées via `/api/entries` sont chargées dans une WebView Android sans frontière de confiance suffisante entre contenu serveur et contexte de rendu actif.
- **Produit :** wallabag Android <= 2.6.0.
- **Navigateurs :** Android WebView.
- **Identifiants :** CVE-2026-82089 / GHSA-q2g2-www6-wf5h.
- **Plateforme / source d'origine :** CVE/MITRE et advisory GitHub wallabag, publiés/référencés le 28 août 2026.
- **Description non destructive :** injecter dans une entrée de test autorisée un marqueur HTML inoffensif et vérifier si la chaîne `API -> stockage/cache -> WebView` le transforme en DOM actif. Ne pas utiliser d'appel réseau, de lecture de secrets ni d'API natives.
- **Intérêt corpus :** couvrir les XSS dont la source est une API applicative considérée à tort comme « de confiance », notamment dans les clients mobiles hybrides. Ajouter des variantes avec contenu persistant, synchronisation et lecture hors-ligne.
- **Statut :** `à intégrer`
- **Sources :** https://www.cve.org/CVERecord?id=CVE-2026-82089 ; https://vulnerability.circl.lu/vuln/cve-2026-82089 ; https://github.com/wallabag/wallabag/security/advisories/GHSA-q2g2-www6-wf5h

### 2026-08-27 — Netron <= 9.1.2 — DOM XSS dans une application desktop Electron via champs de modèle

- **Famille :** `dom-xss`, `electron`, `desktop`, `innerhtml`
- **Contexte :** des champs contrôlés par un fichier de modèle sont rendus dans la barre latérale via HTML non échappé ; dans l'application desktop Electron, le script s'exécute dans un contexte plus privilégié qu'une page web ordinaire.
- **Produit :** Netron <= 9.1.2 ; corrigé à partir de 9.1.3.
- **Navigateurs :** Electron 42.3.3 / Chromium embarqué selon l'advisory.
- **Identifiants :** CVE-2026-79718, CVE-2026-79719, CVE-2026-79720.
- **Plateforme / source d'origine :** HiddenLayer SAI Security Advisory, Esteban Tonglet, publié le 27 août 2026.
- **Description non destructive :** ouvrir uniquement un modèle de test local contenant un marqueur HTML neutre dans un champ de nom et vérifier s'il devient un nœud DOM interprété dans la barre latérale. Ne pas effectuer de requêtes réseau ni tester de chaîne vers une vulnérabilité du moteur Chromium.
- **Intérêt corpus :** ajouter une classe `untrusted file metadata -> innerHTML -> Electron renderer`, avec comparaison entre rendu web et application desktop. Ce cas rappelle qu'une XSS dans un shell Electron doit être testée avec des contraintes de contexte distinctes d'une XSS navigateur.
- **Statut :** `à intégrer`
- **Sources :** https://www.hiddenlayer.com/sai-security-advisory/2026-08-netron ; https://github.com/lutzroeder/netron/commit/cd14bad8c9132b1aaf1d197fe61925575f194f00

### 2026-08-26 — SunEditor <= 3.1.3 — DOM XSS dans le plugin Embed après parsing d'iframe

- **Famille :** `dom-xss`, `sanitizer-bypass`, `domparser`, `editor-embed`
- **Contexte :** contenu HTML fourni au plugin Embed, parsé avec `DOMParser`, puis certains nœuds sont recréés et ajoutés au DOM actif après un embed valide.
- **Produit :** SunEditor <= 3.1.3 ; corrigé en 3.1.4.
- **Navigateurs :** navigateurs exécutant le DOM standard ; le problème est lié au flux applicatif du plugin plutôt qu'à une divergence moteur spécifique.
- **Identifiants :** CVE-2026-54606 / GHSA-w93q-cq9w-58p7.
- **Plateforme / source d'origine :** advisory SunEditor / GitHub Security Advisory ; CVE publié/indexé le 26 août 2026.
- **Description non destructive :** le plugin analyse un fragment d'embed, puis peut recréer un élément externe contrôlé par l'entrée et l'attacher au document actif. Pour un corpus autorisé, remplacer toute ressource active par un marqueur local neutre et vérifier uniquement qu'un nœud inattendu survit au pipeline `parse -> inspect -> recreate -> append`.
- **Intérêt corpus :** ajouter des tests où un élément autorisé sert de préfixe à des nœuds frères non attendus ; vérifier que la sanitisation porte sur l'ensemble du fragment et qu'aucun nœud actif n'est recréé après validation. Ce cas complète les tests classiques de sanitisation en ciblant la réintroduction d'un nœud après `DOMParser`.
- **Statut :** `à intégrer`
- **Sources :** https://github.com/JiHong88/suneditor/security/advisories/GHSA-w93q-cq9w-58p7 ; https://nvd.nist.gov/vuln/detail/CVE-2026-54606 ; https://advisories.gitlab.com/npm/suneditor/CVE-2026-54606/

### 2026-08-25 — PortSwigger — nom de balise comme source JavaScript / transformation DOM

- **Famille :** `dom-xss`, `parser-differential`, `waf-bypass`, `html-parser`
- **Contexte :** balises HTML non standard dont le nom est relu via des propriétés DOM telles que `localName`, puis réutilisé comme donnée dans un contexte JavaScript, URL ou HTML.
- **Produit :** comportement navigateur / DOM, pas un produit unique.
- **Navigateurs :** Chrome/Blink, Firefox/Gecko, Safari/WebKit et Edge selon la publication.
- **Identifiants :** aucun CVE ; recherche PortSwigger.
- **Plateforme / source d'origine :** PortSwigger Research, Gareth Heyes.
- **Description non destructive :** la recherche montre que le nom d'une balise peut transporter une chaîne transformée par le parseur puis être relue par le DOM avec une casse ou une segmentation différente. Des propriétés comme `localName`, `part` et `classList` peuvent ensuite fournir ces données à un gestionnaire d'événement ou à une API DOM. Pour le corpus, utiliser uniquement des marqueurs inoffensifs et vérifier la transformation `source HTML -> DOM -> valeur relue`, sans exécution sensible.
- **Intérêt corpus :** ajouter des cas où la charge utile logique n'est pas portée par un attribut classique mais par le **tag name** lui-même ; couvrir les transformations de casse, caractères inhabituels, séparateurs Unicode, focusabilité (`tabindex`/`contenteditable`) et réutilisation via `localName`, `part` ou `classList`. Ces cas sont particulièrement utiles pour évaluer les blocklists, normalisations et signatures WAF qui supposent des noms de balises conventionnels.
- **Statut :** `à intégrer`
- **Source :** https://portswigger.net/research/whats-in-a-tag-name-javascript-apparently

### 2026-08-23 — justhtml <= 1.13.0 — parser differential / mutation XSS

- **Famille :** `mxss`, `parser-differential`, `sanitizer`
- **Contexte :** politique de sanitisation personnalisée conservant des namespaces étrangers tels que SVG/MathML ou certains conteneurs raw-text.
- **Produit :** justhtml <= 1.13.0 ; corrigé en 1.14.0.
- **Identifiant :** CVE-2026-5751 / GHSA-r758-8hxw-4845.
- **Description non destructive :** une entrée peut être considérée sûre après sanitisation mais produire un DOM différent et potentiellement actif après re-parsing. Le cas de test recommandé compare le DOM sérialisé avant/après re-parsing avec un marqueur inoffensif.
- **Intérêt corpus :** ajouter un pipeline `sanitize -> serialize -> reparse -> compare DOM`, avec dimensions SVG, MathML, raw-text et custom policy.
- **Statut :** `à intégrer`
- **Sources :** https://nvd.nist.gov/vuln/detail/CVE-2026-5751 ; https://github.com/EmilStenstrom/justhtml/security/advisories/GHSA-r758-8hxw-4845

### 2026-08-23 — justhtml <= 1.11.0 — HTML vers Markdown puis rendu HTML

- **Famille :** `sanitizer`, `representation-change`
- **Contexte :** conversion d'un document parsé vers Markdown via `to_markdown()`, suivie d'un rendu Markdown acceptant le HTML brut.
- **Produit :** justhtml <= 1.11.0 ; corrigé en 1.12.0.
- **Identifiant :** CVE-2026-8445 / GHSA-3rcm-vjrc-p45j.
- **Description non destructive :** certains caractères HTML significatifs présents dans des nœuds texte peuvent être réémis tels quels dans le Markdown et retrouver une sémantique HTML lors d'un rendu ultérieur. Les tests doivent utiliser des marqueurs inoffensifs et vérifier le changement de représentation.
- **Intérêt corpus :** ajouter un pipeline `HTML -> parser/sanitizer -> Markdown -> Markdown renderer -> HTML` et vérifier les différences d'interprétation.
- **Statut :** `à intégrer`
- **Sources :** https://nvd.nist.gov/vuln/detail/CVE-2026-8445 ; https://github.com/EmilStenstrom/justhtml/security/advisories/GHSA-3rcm-vjrc-p45j

### 2026-08-17 — DOMPurify <= 3.2.6 — SVG SMIL `animateTransform` spécifique Safari

- **Famille :** `svg`, `sanitizer`, `browser-differential`
- **Contexte :** traitement d'attributs animés SVG/SMIL et différence d'implémentation entre WebKit, Blink et Gecko.
- **Produit :** anciennes branches DOMPurify <= 3.2.6 pour ce vecteur ; les versions récentes comportent des contrôles supplémentaires sur les `href` animés.
- **Navigateurs :** Safari/WebKit principalement.
- **Description non destructive :** la recherche montre qu'une divergence du moteur SVG peut modifier la valeur animée d'un attribut après sanitisation. Pour le corpus, tester la structure et l'évolution des attributs avec un marqueur neutre plutôt qu'une action JavaScript sensible.
- **Limites publiées :** interaction utilisateur requise et dépendance aux règles CSP autorisant certains schémas d'URL.
- **Intérêt corpus :** introduire l'axe `engine = Blink | Gecko | WebKit` dans les tests SVG et comparer `baseVal`/`animVal` lorsqu'applicable.
- **Statut :** `à intégrer`
- **Source :** https://mizu.re/post/dompurify-bypass-smil-animatetransform-safari

### 2026-08-03 — DOMPurify <= 3.4.12 — subtree détaché avec `IN_PLACE`

- **Famille :** `sanitizer`, `dom-xss`, `lifecycle`
- **Contexte :** sanitisation `IN_PLACE` avec hook retirant un élément pendant le parcours.
- **Produit :** DOMPurify <= 3.4.12 ; corrigé en 3.4.13.
- **Identifiant :** GHSA-55q2-fjhq-7xh7.
- **Description non destructive :** lorsqu'un hook détache un nœud, certains descendants pouvaient rester actifs alors même que la racine retournée paraissait propre. Un test de régression peut vérifier qu'aucun descendant détaché ne conserve de gestionnaire actif, avec un simple marqueur local.
- **Intérêt corpus :** ajouter des scénarios de cycle de vie DOM : `dirty subtree -> hook removal -> detached descendants -> post-sanitize state`.
- **Statut :** `à intégrer`
- **Source :** https://github.com/cure53/DOMPurify/security/advisories/GHSA-55q2-fjhq-7xh7

---

### 2026-12-26 — HTML Minifier : intégrité des frontières de modèles

- **Famille :** `parser-differential`, `defensive-validation`
- **Contexte :** minification de documents HTML après rendu.
- **Produit :** html-minifier 1.0.0 à 5.6.1 ; correctif 5.6.2. Variantes html-minifier-next et html-minifier-terser également signalées, sans correctif indiqué.
- **Navigateurs :** Chrome 158.0.8127.88 selon la divulgation ; autres non confirmés.
- **Identifiants :** CVE-2026-162106 / GHSA-xwg2-h89f-j6f4.
- **Plateforme / source d'origine :** mainteneur j9t, GitHub Security Advisories ; CVE publiée le 29 décembre, indexation GHSA le 30 décembre 2026.
- **Description non destructive :** perte de garanties structurelles lors du traitement des fragments de modèles par le minificateur ; distincte des quatre avis précédemment recensés. CVSS 3.1 : 6,1.
- **Intérêt corpus :** vérifier avec des données inertes la conservation des frontières structurelles et du contenu textuel avant et après transformation.
- **Statut :** `à intégrer` (test non exécuté).
- **Sources :** https://github.com/advisories/GHSA-xwg2-h89f-j6f4 ; https://osv.dev/vulnerability/GHSA-xwg2-h89f-j6f4 ; https://advisories.gitlab.io/npm/html-minifier/CVE-2026-162106/

## Journal de mise à jour

- **2027-01-02** — Ajout de CVE-2026-163926 / GHSA-5pv5-pv6g-f82x et CVE-2026-163938 : isolation des documents hébergés, scénario défensif commun, sources recoupées ; tests non exécutés.

- **2027-01-02** — Ajout de Maigret (CVE-2026-163750 / GHSA-4p67-cm7c-6qhj), contrôle de régression du rendu textuel des paramètres persistants ; correctif confirmé par les notes mainteneur.

- **2027-01-01** — Rattrapage de GHSA-pj59-fvjc-74pp / CVE-2026-144958 et CVE-2026-144959 : intégrité du traitement HTML ; avis mainteneur recoupé, tests non exécutés.

- **2027-01-01** — Ajout de CVE-2026-156984 (Velociraptor) : neutralité du rendu des journaux ; source CNA recoupée, contrôle défensif non exécuté.

- **2027-01-01** — Ajout de CVE-2026-145693 (Exchange OWA) : isolation du rendu des messages et couverture navigateur ; rattrapage, avis primaire recoupé, aucun test exécuté.

- **2027-01-01** — Ajout de CVE-2026-156094 : intégrité du rendu des traductions JupyterLab / Notebook ; rattrapage du 19 décembre, sources CNA et NVD recoupées, tests non exécutés.

- **2026-12-31** — Ajout de deux avis SiYuan (CVE-2026-163656 et CVE-2026-163657) : notifications et séparation du contenu importé ; sources mainteneur recoupées avec les index CVE, registre officiel inaccessible directement, contrôles non exécutés.

- **2026-12-31** — Ajout de CVE-2026-160829 (OpenWrt LuCI) : neutralité des métadonnées réseau ; CNA recoupé, correctif référencé mais non consulté directement, contrôle défensif non exécuté.

- **2026-12-31** — Ajout dédupliqué de LibreNMS CVE-2026-161964 : cohérence de l'encodage entre vues de supervision ; publication primaire et indexation distinguées.

- **2026-12-31** — Rattrapage de CVE-2026-14473 / GHSA-5929-pjv6-jq7r (Baserow) : intégrité du rendu Markdown ; avis primaire recoupé, test non exécuté.

- **2026-12-31** — Rattrapage de CVE-2026-156107 / GHSA-mrp8-89fh-4g5j (JupyterLab) : validité du consentement lié au contenu ; avis mainteneur recoupé, test défensif non exécuté.

- **2026-12-30** — Ajout de CVE-2026-162106 / GHSA-xwg2-h89f-j6f4 : intégrité des frontières de modèles HTML Minifier, correctif 5.6.2 ; sources recoupées, test non exécuté.

- **2026-12-30** — Ajout de CVE-2026-151341 (MediaWiki) : intégrité du rendu de coloration syntaxique ; sources primaires recoupées, régression inerte non exécutée.

- **2026-12-30** — Ajout de CVE-2026-162107, CVE-2026-162109, CVE-2026-162111, CVE-2026-162112 : quatre contrôles défensifs de minification, regroupés par produit ; tests non exécutés.

- **2026-12-29** — Ajout dédupliqué de Koillection (CVE-2026-161408) : contrôle défensif du rendu des légendes de galerie ; correctif 1.9.0, recoupement documentaire OSV/GHSA/Tenable.

- **2026-12-29** — Ajout de deux avis lxml-html-clean (CVE-2026-141555 et CVE-2026-141556), regroupés par produit ; sources mainteneur et Ubuntu recoupées, tests non exécutés.

- **2026-12-29** — Ajout de CVE-2026-158278 / GHSA-m5mx-r6vf-843p (Outstatic) : typage HTTP et isolation des médias ; registre CNA recoupé, avis mainteneur inaccessible, tests non exécutés.

- **2026-12-29** — Ajout de CVE-2026-153512 (Redactor JS, validation du contenu éditorial) ; rattrapage, correctif non confirmé, aucun test exécuté.

- **2026-12-28** — Ajout de quatre références Zimbra regroupées par famille (CVE-2026-93647, CVE-2026-93648, CVE-2026-93641, CVE-2026-93642) ; source primaire Rapid7, rattrapage, tests non exécutés.

- **2026-12-28** — Rattrapage de CVE-2026-152731 / GHSA-j8v9-xh93-4qww (Symfony UX Icons) : validation intégrale des données et cohérence du cache ; source CNA, tests non exécutés.

- **2026-12-27** — Ajout de CVE-2026-158883 / GHSA-h5qj-6j4p-p8f9 et CVE-2026-160393 : garanties de rendu et isolation des fichiers ; sources CNA recoupées, tests non exécutés.

- **2026-12-27** — Ajout de GHSA-5595-6v3p-453q (OWASP Java HTML Sanitizer) : validation CSS des politiques personnalisées ; source mainteneur, contrôle défensif non exécuté.

- **2026-12-27** — Ajout de GHSA-hfjw-hcgj-385x et GHSA-fxg9-3c4x-hx6v (OWASP Java HTML Sanitizer) : intégrité des frontières de rendu ; source mainteneur, contrôles non exécutés.

- **2026-12-27** — Ajout de GHSA-28jq-q57x-2h3r et GHSA-w86w-3vj4-3qcv : deux avis OWASP, contrôles défensifs non exécutés.

- **2026-12-27** — Ajout de CVE-2026-160210 et CVE-2026-160394 : contrôles défensifs du rendu et de l'isolation ; sources CVE relayées recoupées, tests non exécutés.

- **2026-12-27** — Ajout de CVE-2026-155701 (EasyDiscuss) et GHSA-fhqp-jwrr-q4p5 (Odysseus, rattrapage) ; contrôles défensifs non exécutés, source fournisseur EasyDiscuss inaccessible directement.

- **2026-12-26** — Ajout de CVE-2026-152730 / GHSA-xc58-gx8m-36qq : intégrité du rendu SVG après transformation ; rattrapage, sources recoupées, tests non exécutés.

- **2026-12-26** — Ajout de CVE-2026-158933 / GHSA-62xx-c6q9-w96c (Gravitee) : cohérence de la sanitisation documentaire ; PR mainteneur et CNA recoupés, test non exécuté.

- **2026-12-26** — Rattrapage de CVE-2026-152729 / GHSA-8f38-pqj2-jg75 (Symfony UX Icons) : correctif complémentaire, contrôle défensif non exécuté.

- **2026-12-25** — Ajout de CVE-2026-159568 / GHSA-88wr-8qw5-5gwv (Argo CD) : intégrité du rendu SVG des badges ; publication initiale et indexation CVE distinguées, contrôle défensif non exécuté.

- **2026-12-25** — Ajout des deux avis Poppler CVE-2026-158800 et CVE-2026-158801, regroupés par pipeline de conversion ; correctif non confirmé, contrôles non exécutés.

- **2026-12-25** — Ajout de deux entrées dédupliquées : UX4G (CVE-2026-158620 à 158623) et Docutils (CVE-2026-144966, rattrapage après actualisation du 22 décembre) ; contrôles défensifs non exécutés.

- **2026-12-25** — Ajout de CVE-2026-159648 / GHSA-8j9x-gppp-695h (Huginn) : séparation du rendu des descriptions et des infobulles ; avis mainteneur recoupé, contrôle défensif non exécuté.

- **2026-12-25** — Ajout de CVE-2026-155759 (AngularJS) : validation de la provenance des ressources ; sources recoupées, contrôle défensif non exécuté.

- **2026-12-24** — Ajout de CVE-2026-154784 / GHSA-mr2p-7qj4-wg92 (Open WebUI) : intégrité du rendu textuel des infobulles ; injection HTML/CSS distinguée de l'exécution JavaScript, contrôle défensif non exécuté.

- **2026-12-24** — Ajout de CVE-2026-155758 (AngularJS) : cohérence de la validation des liens ; publication HeroDevs recoupée avec CVE, contrôle défensif non exécuté.

- **2026-12-24** — Ajout de CVE-2026-151212 / GHSA-qgc5-x2ww-hfwf (Sylius) : validation des redirections OAuth ; bulletin CERT Polska recoupé, contrôle défensif non exécuté.

- **2026-12-23** — Ajout de CVE-2026-145156 / GHSA-8g6g-w2rq-xcmc (sanitize-html) : cohérence du filtrage SVG animé ; dates initiale et d'indexation distinguées, contrôle défensif non exécuté.

- **2026-12-23** — Ajout de la recherche PortSwigger du 22 décembre : limites des hypothèses syntaxiques en JavaScript ; source primaire, contrôle défensif non exécuté.

- **2026-12-22** — Ajout de CVE-2026-152734 / GHSA-vvm9-9738-r68q (Symfony UX Live Component) : cohérence du type de contenu dans les vues d'erreur ; bulletin mainteneur recoupé avec la fiche CVE, contrôle défensif non exécuté.

- **2026-12-18** — Ajout de la recherche PortSwigger du 17 décembre : intégrité des métadonnées HTTP et du rendu ; source primaire, contrôles défensifs non exécutés.

- **2026-12-14** — Ajout de DOM Invader v3 (PortSwigger) : distinction méthodologique entre flux observés et efficacité des protections CSP/Trusted Types ; source primaire, contrôle défensif non exécuté.

- **2026-12-08** — Ajout de GHSA-xv7p-c2jx-4fj7 (Angular) : intégrité de la compilation des templates hybrides, correctif complémentaire confirmé par le mainteneur ; contrôle défensif non exécuté.

- **2026-12-06** — Ajout de CVE-2026-115868 (Django) : intégrité du rendu après troncature HTML ; bulletin mainteneur recoupé, contrôle défensif non exécuté.

- **2026-12-05** — Ajout de CVE-2026-145078 / GHSA-62qw-cq6m-mrh6 (SiYuan) : cohérence des protections du rendu collaboratif ; avis mainteneur recoupé, contrôle défensif non exécuté.

- **2026-12-05** — Ajout de CVE-2026-144461 (OPNsense) : cohérence du rendu des journaux en continu ; publication CVE récente, correctif historique confirmé par le mainteneur, contrôle défensif non exécuté.

- **2026-12-04** — Ajout groupé de CVE-2026-144407 et CVE-2026-144408 (Vue I18n) : intégrité du rendu des traductions HTML ; avis mainteneurs recoupés, contrôles non exécutés.

- **2026-12-04** — Ajout de CVE-2026-144292 / GHSA-hrxw-jjj6-2g2j : stabilité de la protection des templates DOMPurify ; avis primaire recoupé, contrôle défensif non exécuté.

- **2026-12-03** — Ajout de HyperText Mischief Language (PortSwigger) et CVE-2026-126070 (Rails Action View) : contrôles défensifs de stabilité du rendu et d'échappement contextuel ; tests non exécutés.

- **2026-12-03** — Ajout de GHSA-wmr3-xg9x-vc55 (Gitea) : provenance et rendu sûr des aperçus de références ; version corrective déclarée par le mainteneur, plage affectée à confirmer.

- **2026-12-03** — Ajout de CVE-2026-124493 / GHSA-h9pq-57qf-vvfh : cohérence du rendu des titres SunEditor ; avis mainteneur recoupé, contrôle défensif non exécuté.

- **2026-12-02** — Ajout des avis Rails et Symfony : isolation des politiques de filtrage et correctifs SVG ; contrôles défensifs non exécutés.

- **2026-12-02** — Ajout de GHSA-j8cx-q7xw-8r7f ; contrôle défensif du rendu, source primaire, test non exécuté.

- **2026-10-16** — Ajout de 5 références vérifiées : GHSA-9f9v-vm6w-3wx6, GHSA-q2ph-j76w-c7qx, GHSA-9g92-9qj5-cqjc, CVE-2026-14990, MathLive 0.111.1 2026-10-09 ; mécanismes et préconditions, tests inertes et sources primaires.

- **2026-10-15** — Deux cas YouTrack (Mermaid/LaTeX et toast d'erreur workflow), tests neutralisés.

- **2026-10-11** — Rattrapage des advisories SiYuan et Ghost (six cas), dédupliqués et neutralisés.

- **2026-10-10** — Rattrapage de trois cas DOMSanitizer et deux cas Indico ; entrées non destructives et dédupliquées.

- **2026-10-09** — Ajout de GHSA-6688-9rhm-gjv2 : retour d'une racine raw-text exclue en mode IN_PLACE, avec régression de parsing non destructif.

- **2026-10-09** — Ajout de GHSA-p98j-92pf-mc4p : défaut de neutralisation de sous-arbres dans les hooks afterSanitize de DOMPurify IN_PLACE, avec test sentinelle inerte.

- **2026-10-09** — Ajout de Handlebars CVE-2026-106444 (précompilation JavaScript puis frontière de parsing HTML inline) et JHipster CVE-2026-107303 (MIME Blob persisté puis document `blob:`), avec régressions non destructives et sources primaires.

- **2026-10-09** — Ajout de CVE-2026-94448 : réinitialisation du contexte dans Go html/template, cas de régression inerte.

- **2026-10-09** — Ajout de 2 cas supplémentaires vérifiés et dédupliqués : Payload CMS CVE-2026-105862 (validation SVG sur tous les chemins de téléversement, distincte de XML/XSL CVE-2026-105868) et Ghost CVE-2026-105649 (miniatures SVG et discordance extension/contenu, distincte du bookmark CVE-2026-105651). Tests de régression inertes, sources et correctifs primaires ; dates de publication et d'indexation distinguées.

- **2026-10-09** — Ajout de 6 cas dédupliqués et non destructifs : Basecamp/Fizzy HackerOne #3943339 (pagination Turbo + blob Active Storage/MIME), Vue SSR GHSA-g2v6-rqmx-r4w6 (CR dans nom d'attribut), ProseMirror CVE-2026-104847 (contexte clipboard non validé), CommonMark GHSA-97jj-33gv-5xf9 (frontière fin de chaîne du filtre raw HTML), Payload CVE-2026-105868 (XML/XSL same-origin) et Ghost CVE-2026-105651 (bookmark remote-fetch non-image). Les dates primaires et d'indexation sont distinguées.

- **2026-09-29** — Ajout de CVE-2026-61784 / GHSA-j8r4-32c5-33rc (xhtml-purifier : rupture de frontière d'attribut lors de la sérialisation après sanitisation) et CVE-2026-61825 / GHSA-vj3q-vp3g-j9c8 (Sharp : `data-html-content` comme transport privilégié de HTML à travers le sanitizer).

- **2026-09-15** — Ajout de CVE-2026-54165 / GHSA-m95v-4xq6-grhg : Dobase, échappement correct dans un attribut `data-*` puis décodage par le DOM et réinjection de la valeur via `innerHTML`, retenu comme famille `server attribute escape -> DOM decode -> dataset -> innerHTML reparse`.
- **2026-09-09** — Ajout de CVE-2026-86440 / GHSA-m9p6-76x3-7vxp : MISP Dashboard Button widget, divergence entre validation/parsing d'URL côté PHP et normalisation WHATWG du navigateur, notamment autour des antislashs et des schémas, retenue comme famille `stored URL -> server parser -> href -> browser parser`.
- **2026-09-08** — Ajout de CVE-2026-86484 : XSS stockée dans JetBrains YouTrack via interprétation AngularJS d'un nom d'assigné persisté, retenue comme famille `business data -> client-side template expression -> DOM`.
- **2026-09-05** — Ajout de deux familles publiées le 2 septembre : DiceBear / CVE-2026-68921 (contrat de type statique numérique contournable à l'exécution puis interpolation directe dans du SVG) et BookStack / CVE-2026-84695 (contenu non-image stocké puis servi via une route de galerie sans validation finale suffisante du type de contenu).
- **2026-09-04** — Ajout de CVE-2026-85061 / GHSA-jrc7-96c5-q579 : bypass de sanitizer MapLibre GL JS causé par la suppression d'attributs pendant l'itération indexée d'une `NamedNodeMap` live, pouvant faire sauter un attribut interdit adjacent.
- **2026-09-03** — Ajout de GHSA-9rjx-3jch-6vjf : collision sémantique entre résolution d'entités DTD en XML pendant la sanitisation SVG et références de caractères nommées HTML5 après sérialisation et insertion inline.
- **2026-09-02** — Ajout de deux familles significatives publiées le 1er septembre : league/commonmark (U+000C FORM FEED créant un différentiel entre filtrage d'attributs et parsing HTML) et WPBakery Page Builder (sanitisation appliquée avant décodage Base64, puis rendu brut après changement de représentation).
- **2026-09-01** — Ajout de Helix Ultimate / CVE-2026-78077 : valeurs persistées dans le JSON de MegaMenu rendues dans plusieurs contextes, avec durcissement de l'échappement contextuel et de surfaces voisines dans 2.2.10.
- **2026-08-31** — Ajout de Readest (document `srcdoc` imbriqué survivant à une configuration DOMPurify trop permissive dans un shell Tauri) et SiYuan (métadonnées persistantes de blocs réutilisées dans plusieurs sinks secondaires : hints, backlinks et breadcrumbs).
- **2026-08-30** — Ajout de trois familles : Formwork (`Referer` -> statistiques admin), PrivateBin (MIME contrôlé -> `blob:` same-origin) et LiteSpeed Cache (réécriture regex d'attributs `<img>`). La divergence de versions Formwork entre GHSA et CVE est documentée explicitement.
- **2026-08-28** — Ajout de trois familles significatives : Pocket Android (HTML externe vers WebView avec pont natif), wallabag Android (API vers WebView) et Netron desktop (métadonnées de fichier vers `innerHTML` dans Electron).
- **2026-08-27** — Ajout de CVE-2026-54606 / GHSA-w93q-cq9w-58p7 : réintroduction d'un nœud actif après parsing d'un fragment Embed dans SunEditor.
- **2026-08-26** — Ajout de la recherche PortSwigger du 25 août sur l'utilisation du nom de balise comme source JavaScript / transformation DOM.
- **2026-08-25** — Initialisation du fichier et ajout des premières entrées vérifiées de la veille d'août 2026.
