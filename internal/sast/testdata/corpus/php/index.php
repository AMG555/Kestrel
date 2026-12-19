<?php
$cmd = $_GET['cmd'];
shell_exec($cmd);
$data = $_POST['data'];
unserialize($data);
$password = "s3cr3t-value-987654";
?>
