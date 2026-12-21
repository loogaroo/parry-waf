<?php

declare(strict_types=1);

/*
 * Legitimate cases (French applications) that must produce NO detection
 * at paranoia level 1. The data stays in French on purpose.
 *
 * Same format as attacks.php (without "expect").
 */

$corpus = [
    // Apostrophes and everyday text.
    "Aujourd'hui, l'équipe sélectionne les meilleurs candidats.",
    "L'union fait la force, or ce n'est pas toujours vrai.",
    'Il faut select le bon fichier puis drop la table de jeu dans le carton.',
    "Je voudrais l'or et l'argent, ou rien du tout.",
    'SELECT est un mot anglais qui signifie « choisir » ; UNION signifie « union ».',
    'Union européenne : sélection des pays membres pour 2025.',
    'Drop shipping : comment ça marche ?',
    "O'Reilly's book -- second edition",
    "C'est l'heure ; tout le monde dehors !",
    "Rock'n'roll, c'est la vie.",
    "J'ai dit 'oui' or il a dit 'non'.",
    "aujourd'hui' or 'demain'",
    "L'exécution du programme s'est terminée sans erreur.",
    'Le système (Linux) fonctionne correctement.',
    "Mon mot de passe préféré ? « l'été 2024 » !",
    "L'utilisateur « root » est désactivé depuis l'an dernier.",
    "J'ai vu le film « Le Système » hier soir, c'était l'éclate.",
    'Union Sportive de Lyon - sélection 2024',
    'Script de la pièce de théâtre : acte I, scène 2.',
    "L'expression (a+b)*c = d est vraie si d vaut 12.",
    'Entre 1 et 2 = 3 ? Non, 1 + 2 = 3.',
    'Prix < 100 € et > 50 €',
    '5 < 6 et 7 > 3, tout le monde le sait.',
    "Je t'aime <3",
    '<<Important>> lire attentivement avant de signer',
    'Note : 18/20 (très bien) ; moyenne : 14,5',
    "Mes notes : 1) acheter du pain ; 2) payer l'EDF ; 3) appeler maman",
    'Du 1er au 3 : -20 % sur tout !',
    "Prière de passer à l'accueil (bâtiment B) avant 9h.",
    'Q&A : questions/réponses',
    'Pierre & Marie Curie',
    "M&M's ; c'est bon",
    'Tom & Jerry ; Laurel | Hardy',
    'Le chat ; le chien | la souris & le hamster',
    "J'utilise PowerShell et bash au quotidien, ainsi que cat et ls.",
    'cat, ls et id sont des commandes Unix célèbres.',
    'Le fichier config.php est dans le dossier « réglages ».',
    'Réf. #12345 -- urgent',
    'Hello world! #laravel #php #symfony',
    'Rendez-vous le 12/05/2024 à 10:00, salle 3.',
    'Chemin : Documents/Factures/2024',
    'C:\\Users\\Pierre\\Documents\\Contrat.pdf',
    'Voir ../chapitre-2 pour la suite.',
    "Bonjour,\nje vous écris au sujet de l'annonce n°45.\nCordialement,\nMarie",
    "Ligne 1\r\nLigne 2\r\n\r\nParagraphe suivant.",

    // E-mails, URLs, phone numbers, amounts.
    'jean-pierre.dupont+test@exemple.fr',
    "o'connor@mail.ie",
    'Envoyez le fichier à contact@exemple.fr ou appelez le 01 23 45 67 89',
    'https://www.exemple.fr/produits?id=12&tri=prix',
    'http://exemple.com/page.php?article=3&lang=fr',
    'https://exemple.fr/blog/l-union-fait-la-force#commentaires',
    'https://maps.google.com/?q=48.8566,2.3522',
    '+33 6 12 34 56 78',
    '06.12.34.56.78',
    '(+33) 1-23-45-67-89',
    '1 234,56 €',
    '-15,00 €',
    '$1,000.00',
    '50 % de remise',
    '2 x 3 = 6',
    'SKU: ABC-123_v2.0',

    // Markdown and JSON.
    "# Titre\n\n**Gras** et _italique_\n\n- item 1\n- item 2\n\n[lien](https://exemple.fr)",
    "```php\necho 'bonjour';\n```",
    "> Citation : « l'avenir appartient à ceux qui se lèvent tôt »",
    '| Nom | Prix |\n|-----|------|\n| Chaise | 49 € |',
    '{"nom": "Dupont", "age": 42, "ville": "Lyon"}',
    ['payload' => '{"commande": {"lignes": [{"ref": "A-12", "qte": 2}], "note": "Livrer après 18h, merci !"}}', 'via' => 'json'],

    // Legitimate headers, paths and user agents.
    ['payload' => 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36', 'via' => 'ua'],
    ['payload' => 'Mozilla/5.0 (Macintosh; Intel Mac OS X 14_4) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.4 Safari/605.1.15', 'via' => 'ua'],
    ['payload' => 'Mozilla/5.0 (iPhone; CPU iPhone OS 17_4 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.4 Mobile/15E148 Safari/604.1', 'via' => 'ua'],
    ['payload' => 'Mozilla/5.0 (X11; Linux x86_64; rv:125.0) Gecko/20100101 Firefox/125.0', 'via' => 'ua'],
    ['payload' => 'Mozilla/5.0 (Linux; Android 14; SM-S918B) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0 Mobile Safari/537.36', 'via' => 'ua'],
    ['payload' => 'Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)', 'via' => 'ua'],
    ['payload' => 'curl/8.7.1', 'via' => 'ua'],
    ['payload' => 'https://www.google.com/search?q=l%27%C3%A9quipe+union+select', 'via' => 'header:referer'],
    ['payload' => '/', 'via' => 'path'],
    ['payload' => '/produits/chaise-en-bois', 'via' => 'path'],
    ['payload' => "/fr/l'%C3%A9quipe", 'via' => 'path'],
    ['payload' => '/.well-known/security.txt', 'via' => 'path'],
    ['payload' => '/api/v1/users/12/orders', 'via' => 'path'],
    ['payload' => '/blog/2024/05/l-union-fait-la-force', 'via' => 'path'],
    ['payload' => '/documents/rapport-final.pdf', 'via' => 'path'],
    ['payload' => '/select-option', 'via' => 'path'],
    ['payload' => '/admin/drop-zone', 'via' => 'path'],
    ['payload' => '/index.php', 'via' => 'path'],
    ['payload' => 'q=chaise%20en%20bois&page=2&tri=prix-asc', 'via' => 'query'],
];

return [...$corpus, ...require __DIR__.'/legitimate-extra.php'];
