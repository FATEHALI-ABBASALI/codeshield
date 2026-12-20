<?php
$cmd = $_GET["cmd"];
system($cmd);

$name = $_GET["name"];
echo $name;

$file = $_GET["file"];
echo file_get_contents("/var/data/" . $file);

$obj = unserialize($_POST["data"]);
