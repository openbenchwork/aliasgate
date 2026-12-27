<?php
// Harmless canary echo backend. Reports the keys a PHP/CGI-style app trusts.
header('Content-Type: application/json');
$http = [];
foreach ($_SERVER as $k => $v) {
    if (str_starts_with($k, 'HTTP_')) {
        $http[$k] = $v;
    }
}
ksort($http);
echo json_encode([
    'backend' => 'php',
    'remote_user' => $_SERVER['HTTP_REMOTE_USER'] ?? null,
    'remote_groups' => $_SERVER['HTTP_REMOTE_GROUPS'] ?? null,
    'x_authenticated_user' => $_SERVER['HTTP_X_AUTHENTICATED_USER'] ?? null,
    'x_legit_trace' => $_SERVER['HTTP_X_LEGIT_TRACE'] ?? null,
    'x_team_role' => $_SERVER['HTTP_X_TEAM_ROLE'] ?? null,
    'http' => $http,
]);
