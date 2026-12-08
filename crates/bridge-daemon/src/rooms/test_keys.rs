//! Throwaway SSH keys for the tests only, made with `ssh-keygen` (OpenSSH for Windows). No real
//! system trusts them. Passphrase of the encrypted ones: `test-passphrase-1`.

/// Encrypted ed25519 (aes256-ctr, bcrypt-pbkdf): accepted.
pub(crate) const ENCRYPTED_ED25519: &str = "\
-----BEGIN OPENSSH PRIVATE KEY-----
b3BlbnNzaC1rZXktdjEAAAAACmFlczI1Ni1jdHIAAAAGYmNyeXB0AAAAGAAAABByCSgrbI
jD4x4r7XGDsrCSAAAAGAAAAAEAAAAzAAAAC3NzaC1lZDI1NTE5AAAAIGEWLUJ/2+nL1ogS
Yqj1fZ+zmXheQ7LjEGKrY8CpWCaKAAAAkJ3G0Fem+jRLsOeOek7m6ADZ4cdQFB9zPa3Lab
SrhKS7cQUGoW13EKZysmjoQlzM+3aA6Yc6or6B8W0iQZQHlT0wp63R86AUB2bs+xvElb4H
eb/MYenVQVe8DkOBYccxYUwh5Q3UcH6VEdzcvBY6M5hyrnCZSusnbJMVnBDRWrcRN11AtC
Vu4z6OhHclkyY5nw==
-----END OPENSSH PRIVATE KEY-----
";
pub(crate) const ENCRYPTED_ED25519_FINGERPRINT: &str =
    "SHA256:sQILb/p8Ch2sGeu2sNBf14uyb29lWS/wNjsuhu+LTBI";

/// The same kind of key without a passphrase: refused.
pub(crate) const PLAIN_ED25519: &str = "\
-----BEGIN OPENSSH PRIVATE KEY-----
b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW
QyNTUxOQAAACDbXxFgkEld5Ez5S6o0omCXWAjSy7jZGlIuKCIVyErbrQAAAIje0ZOv3tGT
rwAAAAtzc2gtZWQyNTUxOQAAACDbXxFgkEld5Ez5S6o0omCXWAjSy7jZGlIuKCIVyErbrQ
AAAEBmhpL5cGsX3khHfXlJ4Iv/uOhRZciyvJjvnqIuG/oXaNtfEWCQSV3kTPlLqjSiYJdY
CNLLuNkaUi4oIhXIStutAAAABHRlc3QB
-----END OPENSSH PRIVATE KEY-----
";

/// Encrypted, but RSA: refused (unsupported).
pub(crate) const ENCRYPTED_RSA: &str = "\
-----BEGIN OPENSSH PRIVATE KEY-----
b3BlbnNzaC1rZXktdjEAAAAACmFlczI1Ni1jdHIAAAAGYmNyeXB0AAAAGAAAABBMz1TkKu
rHSm8mf/2MBzyEAAAAGAAAAAEAAACXAAAAB3NzaC1yc2EAAAADAQABAAAAgQDAjrXKQLTF
aW0jplfOTjvF2KeBq7DLvBb4gFyC3b4ZJr4d+6+xksoP26n1Q0qY3eWnGHxuuS2PtJN7az
OytknNgW7qb6fBf227qIyShq58TolYcmliHpa4zzP/lvdedNWoKfmpVRWNUqdLhjkI6r+F
Y1w1jxk5vclSrYK1OOa1AwAAAgB515bi7/VKgSUD+eYLjxx8hUClqklRB+YPPwneAfTtR0
SE2W9lG36qu9obaiIfZYIz1uMdGrHVKyhXm7LA0drAj/QVtK8qrxTUccXlxTAuH1La3GC9
iY0jnzw3IzfGgF3KN5Ooyq9b5wfPkkUyt1aGbPvqpV8fxIjVWud+tXBdJMHQJG24qdERVf
GgO9ZSoqry7A8n/eVrQHCO1GU+aLrN4KF+FeRhcqyI+LH5UOin1mIK8XviTOt8iszaGnap
bVxv5foIWSZRo8IpoMEnzz6d8QYkhKQQdHZDnblge/pWEeT2B/9W6Xo6Yx4Eg8T4Iyp3wu
nACKzEFzNZYBct8AA52L2/X3E4JZePQEKqGNFctjv/TOTV6KOKZoMVa3RxfvXPBzue5op0
C1+pf1Wrh1YNZJTNbEoXFayMEdGaQ9mfh/Vhn6XjzgZIJX3meUbhQ8yPu8iHvlZkan3kgP
uLLyxS9mWJLiKNv7Uo2dhXnjkfDfIu4a8n6WpT2VMs5aBADbamTOKSGTY/jhEYD5EC7Ix4
SSTirg835ItSaC5qqT8+XDY6yEcDW3jooc4HEuEA3RfeLJ3aGwnH4fFZsY5stJZzw47sAR
Q5fhYRMcdSpctA1Gx//bhBs7ongZv8LxvFu3yMz6kDkK0rKlUBmq6v+h04MohtjyexKpgn
ZpDEuVxr8A==
-----END OPENSSH PRIVATE KEY-----
";

/// A second encrypted ed25519 key (aes256-ctr, bcrypt-pbkdf, passphrase `test-passphrase-2`):
/// the replacement in the key-replace test (L4).
pub(crate) const ENCRYPTED_ED25519_2: &str = "\
-----BEGIN OPENSSH PRIVATE KEY-----
b3BlbnNzaC1rZXktdjEAAAAACmFlczI1Ni1jdHIAAAAGYmNyeXB0AAAAGAAAABCH9ytk70
vbJP/iHRLseWL3AAAAGAAAAAEAAAAzAAAAC3NzaC1lZDI1NTE5AAAAINZN3c6Upe2uZrzf
jw2129xnQqLuwQu0lTlcCQnS6QsHAAAAkKhNw3RWEJcI4ufzHmR6OIMEDn3l+yV+vIkJnu
/5rT8ioy5VNoNb7TI7PpudSjJXgYO2bIV+vZ7lcKnEgF3CQuYaeox7Epo3Cv+FPj+6qyEU
5PAmgAqHQjBHXc019RCSRWMaGYFmOO2MUByQY1nwFOLfc261wN5kMTNaYjCAoOoDiTikK7
KFRL7zSK1RZWw/Bg==
-----END OPENSSH PRIVATE KEY-----
";
pub(crate) const ENCRYPTED_ED25519_2_FINGERPRINT: &str =
    "SHA256:WhNVry5nf3cnSHGOcAodeQV9VUnr5MJ0+Laxbm3ZukM";
