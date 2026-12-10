<?php
$conn = new PDO('sqlite::memory:');
$conn->query("SELECT * FROM usuarios WHERE nome = '" . $_GET['nome'] . "'");
if ($_POST['password'] == 'admin123') { echo "bem-vindo"; }
$hash = md5($_POST['password']);
eval($_REQUEST['codigo']);
$dados = unserialize($_COOKIE['sessao']);
include $_GET['pagina'];
echo $_GET['busca'];
