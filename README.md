# lfi2rce-console

Petit outil **console navigateur** pour passer d'une **LFI** (Local File Inclusion) à une **RCE** sur une application web PHP, via les wrappers `data://`, `php://input` et `expect://`.

Pas de dépendance, pas d'installation : on colle le script dans la console (F12) **sur la page cible** et tout s'affiche dans un panneau en surimpression.

> ⚠️ **Avertissement** — À usage **éducatif** et de **test**, uniquement sur des systèmes que vous êtes **explicitement autorisé** à tester (labs type HTB/THM, vos propres machines, programmes de bug bounty dans leur scope). L'auteur décline toute responsabilité en cas d'usage illégal.

## Fonctionnement

Le script s'exécute dans l'origine de la page, donc `fetch()` passe sans problème de CORS. Il :

1. cherche automatiquement le `php.ini` (PHP 7.2 → 8.3, `apache2`/`fpm`/`cli`) via `php://filter` et affiche les directives clés (`allow_url_include`, `disable_functions`, `extension=expect`, `open_basedir`) ;
2. détecte le premier wrapper RCE utilisable (`data://`, puis `php://input`, puis `expect://`) ;
3. lance `id`, liste `/` et lit automatiquement les fichiers ressemblant à un flag.

La sortie des commandes est encadrée par des marqueurs générés côté PHP, puis extraite proprement du HTML de la réponse.

## Prérequis sur la cible

- un paramètre vulnérable à l'inclusion de fichiers (par défaut `index.php?language=`) ;
- `allow_url_include = On` pour `data://` et `php://input` ;
- l'extension `expect` chargée pour le wrapper `expect://`.

## Utilisation

1. Ouvre la console du navigateur (**F12 → Console**) sur la page vulnérable.
2. Colle le contenu de [`lfi2rce.js`](./lfi2rce.js).
3. Lance la séquence automatique :

```js
go()
```

### Configuration

En haut du fichier, adapte la cible si besoin :

```js
const CFG = {
  endpoint: "/index.php",     // page vulnérable
  param: "language",          // paramètre vulnérable
  traversal: "../".repeat(8), // profondeur de remontée
};
```

### Commandes disponibles

| Commande | Rôle |
|---|---|
| `go()` | Séquence complète : php.ini → wrapper → `id` → `ls /` → flag |
| `run("cmd")` | Exécute une commande arbitraire et affiche sa sortie |
| `lfi("/etc/passwd", /sh$/)` | Lit un fichier (optionnellement filtré par regex) |
| `clearBox()` | Ferme le panneau (ou double-clic dessus) |

### Exemples

```js
await run("whoami");
await run("find / -name 'config*.php' 2>/dev/null");
await lfi("/etc/passwd", /sh$/);   // comptes avec un shell
```

> Astuce : n'utilise pas le flag `g` dans les regex passées à `lfi()` — `.test()` garde un état interne et saute des lignes.

## Remédiation (côté défense)

- `allow_url_include = Off` (valeur par défaut) et `allow_url_fopen = Off` si possible ;
- ne jamais passer d'entrée utilisateur directement à `include`/`require` → liste blanche de valeurs autorisées ;
- `open_basedir` pour confiner les accès fichiers ;
- ne pas charger l'extension `expect` en production.

## Licence

[MIT](./LICENSE)
