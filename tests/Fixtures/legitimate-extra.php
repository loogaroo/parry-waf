<?php

declare(strict_types=1);

/*
 * Legitimate cases added with the inspection of all headers and the
 * new categories (same format as legitimate.php).
 */

return [
    'JavaScript: Basics of JavaScript Language',
    'Le JavaScript : bases du langage, chapitre 2.',
    'Bonjour {{ prénom }}, votre commande est prête.',
    'Le total est de ${total} € TTC.',
    'Utilisez le code {{ code_promo }} pour -20 % !',
    'Rendez-vous (lundi | mardi) & (jeudi)',
    'Prix : 10$ ou 12$ en promotion.',
    'Price is $10 or less, and $20 for two.',
    '<!-- note interne : à relire -->',
    "On peut écrire onglet=2 dans l'URL de l'onglet.",
    'Formule : (a + b) * c = d',
    'Mon identifiant est (cn) Martin',
    'Le dossier db.sauvegarde est prêt.',
    'Retourner le colis : return@exemple.fr',
    'Mardi : réunion ; mercredi : livraison | jeudi : bilan',
    ['payload' => 'XMLHttpRequest', 'via' => 'header:x-requested-with'],
    ['payload' => 'true', 'via' => 'header:x-inertia'],
    ['payload' => '8f3c2b1a9e7d6c5b4a3f2e1d0c9b8a7f', 'via' => 'header:x-inertia-version'],
    ['payload' => 'https://www.exemple.fr', 'via' => 'header:origin'],
    ['payload' => '00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01', 'via' => 'header:traceparent'],
    ['payload' => 'userId=alice,serverNode=DF%2028,isProduction=false', 'via' => 'header:baggage'],
    ['payload' => 'for=192.0.2.60;proto=https;by=203.0.113.43', 'via' => 'header:forwarded'],
    ['payload' => '1.1 vegur, 1.1 varnish', 'via' => 'header:via'],
    ['payload' => '203.0.113.7', 'via' => 'header:cf-connecting-ip'],
    ['payload' => 'FR', 'via' => 'header:cf-ipcountry'],
    ['payload' => '8f1e2d3c4b5a6978-CDG', 'via' => 'header:cf-ray'],
    ['payload' => 'Root=1-67891233-abcdef012345678912345678', 'via' => 'header:x-amzn-trace-id'],
    ['payload' => 'true', 'via' => 'header:x-livewire'],
    ['payload' => '123.456', 'via' => 'header:x-socket-id'],
    ['payload' => '7c9e6679-7425-40de-944b-e07fc1f90ae7', 'via' => 'header:x-request-id'],
    ['payload' => 'multipart/form-data; boundary=----WebKitFormBoundary7MA4YWxkTrZu0gW', 'via' => 'header:content-type'],
    ['payload' => 'application/json; charset=utf-8', 'via' => 'header:content-type'],
    ['payload' => 'Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0In0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U', 'via' => 'header:authorization'],
    ['payload' => '"Chromium";v="124", "Google Chrome";v="124", "Not-A.Brand";v="99"', 'via' => 'header:sec-ch-ua'],
    ['payload' => 'gzip, deflate, br, zstd', 'via' => 'header:accept-encoding'],
    ['payload' => 'fr-FR,fr;q=0.9,en-US;q=0.8,en;q=0.7', 'via' => 'header:accept-language'],
    ['payload' => 'W/"5e15153d-120f"', 'via' => 'header:if-none-match'],
    ['payload' => 'max-age=0', 'via' => 'header:cache-control'],
];
