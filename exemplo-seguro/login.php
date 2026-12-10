<?php
$conn = new PDO('sqlite::memory:');
$stmt = $conn->prepare('SELECT * FROM usuarios WHERE nome = ?');
$stmt->execute([$_GET['nome']]);
if (password_verify($_POST['password'], $hashSalvo)) { echo "bem-vindo"; }
echo htmlspecialchars($_GET['busca'], ENT_QUOTES, 'UTF-8');
