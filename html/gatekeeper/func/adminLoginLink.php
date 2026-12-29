<?php
// Link to the login page, which offers Google sign-in when it is configured.
// Use it wherever a page says the viewer must log in, so there is always a way in.
function adminLoginLink($szText)
{
	return '<a href="index.php?f=login">'.$szText.'</a>';
}
