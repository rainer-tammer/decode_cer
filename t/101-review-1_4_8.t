use strict; use warnings;
use Test::More;
use FindBin ();
use MIME::Base64 ();
require "$FindBin::Bin/testlib.pl";

# esc()/CGI stand-in (SLES test hosts may lack CGI.pm)
unless ( defined &CGI::escapeHTML ) {
  no warnings 'once';
  *CGI::escapeHTML = sub { my $s=shift; return '' unless defined $s;
    $s=~s/&/&amp;/g; $s=~s/</&lt;/g; $s=~s/>/&gt;/g; $s=~s/"/&quot;/g; return $s; };
}

# Pure / _tlv()-based helpers under test (no Crypt::X509 needed).
main::load_decls( main::limit_decls() );
main::load_decls(
  'sub _tlv', 'sub _der_oid', 'sub _ext_list', 'sub _extensions_der',
  'sub _dup_ext_oid', 'sub _sigalg_mismatch', 'sub _cert_struct_lints',
  'sub _der_validity', 'sub _asn1_time_epoch',
  'sub _wildcard_suffix_risk', 'sub host_matches',
  'sub identity_match', 'sub _idna_to_ascii', 'sub _dns_name_problem',
  'sub _looks_like_ip', 'sub _ip_eq', 'sub _punycode_encode', 'sub _puny_adapt',
  'sub _combined_verdict_model', 'sub _combined_verdict_html', 'sub esc', 'sub _fp',
  # what the structure checks read besides the fields above: the names, the
  # extensions and the key of the certificate
  '%DN_ATTR', '%SPKI_ALG', '%EC_CURVE', '%EC_CURVE_INFO',
  map( { "sub $_" } qw(_tbs_names _dn_string _attr_short _san_display _ext_by_oid _general_names_display
      _othername_display _nc_ip_disp _cert_ext_lints _cert_fatal_lints _ec_point_off_curve _der_items _spki_info
      _spki_from_cert_der _int_hex _hex_bits _curve_names) ),
);
# the map-initialised suffix set is defined here (testlib's grab only reads
# simple scalar/hash decls); _wildcard_suffix_risk reads it from main::
our %WILD_PUBLIC_SUFFIX2 = map { $_ => 1 }
  qw( co.uk org.uk ac.uk com.au net.au co.jp ne.jp com.br com.cn com.tr co.za co.nz co.at );
our ( $DNS_MAX_NAME, $DNS_MAX_LABEL, $X520_MAX_CN );

# Crafted DER fixtures (base64), generated for this review's regression set.
# Each exercises a _tlv()-based helper directly, so no openssl or CPAN module
# is needed to run these checks.
my %FX = (
  GOOD => join('', qw(
    MIIDGjCCAgKgAwIBAgIBATANBgkqhkiG9w0BAQsFADAnMQswCQYDVQQGEwJERTEYMBYGA1UEAwwP
    Q1QgSW50ZXJtZWRpYXRlMB4XDTI2MTIyNDA5MjgzMloXDTI3MDIyNDA5MjgzMlowJzELMAkGA1UE
    BhMCREUxGDAWBgNVBAMMD2xlYWYuY3QuZXhhbXBsZTCCASIwDQYJKoZIhvcNAQEBBQADggEPADCC
    AQoCggEBALilOp1y2EKq57nPmvw+znTegh/1BzXHXi9xX8g7Pus8vEQogbBZyD/nq+xa/G1oEG1E
    pTSWT0Z00DxlwrpTFMCV69QFGvG6S0/xznvv8p+cU+jXJ/iuIu+7xAUrHD2gZ9xCF0zlR5uHWD/5
    3EWOF1HyKv/hd0QNGTGnaMsbcjj6a/u+qg0NT5nwyBW8OeetHzKSW6z8Ag4HvxC8emXzkUOf6MX2
    1GlVGqh4GgOJyd+HeIuH5Soek1kIkqrZTq6qWPhoTkoTVvb91IVpnQxjPta+MvZOuDjDrs5GUIif
    WZpMqU2ywg9fBMu6MvC9TNDs6p4bZK24eexnpaFb7rlh6N8CAwEAAaNRME8wDAYDVR0TAQH/BAIw
    ADAOBgNVHQ8BAf8EBAMCBaAwEwYDVR0lBAwwCgYIKwYBBQUHAwEwGgYDVR0RBBMwEYIPbGVhZi5j
    dC5leGFtcGxlMA0GCSqGSIb3DQEBCwUAA4IBAQA5NB5r+u7eMIekpQwsfSIRKcvbr5yREZlrTyls
    MyRHtAJOv706N3/JC2pMf0EZkLemJQOxtEg7euJ5EVrgax84LVr5LMT2itkD+10epgbya+raVCJo
    8P+8vKou7+Ltih5OwZrhHz/19STUFjuxW0zlCyC68FBQOCT2M5sGrXGfLLvib5zLtns+ZciS8osP
    jEh8W8b4mMRGGq3kauUtzBvpVc3de+sVEWL0W9yXh8B5vo1sizf4joG1yUtnUTrlKH3srSZtIbbH
    eiaadnVNQG6yO+LAsaTe/i9WXymQN6SkW+tHEb38lvS8EzThght1HbJr1pKNy/q9gYeAlj79EAix
  )),
  DUP => join('', qw(
    MIIC9zCCAd+gAwIBAgIBAjANBgkqhkiG9w0BAQsFADAnMQswCQYDVQQGEwJERTEYMBYGA1UEAwwP
    Q1QgSW50ZXJtZWRpYXRlMB4XDTI2MTIyNDA5MjgzMloXDTI3MDIyNDA5MjgzMlowJzELMAkGA1UE
    BhMCREUxGDAWBgNVBAMMD2xlYWYuY3QuZXhhbXBsZTCCASIwDQYJKoZIhvcNAQEBBQADggEPADCC
    AQoCggEBALilOp1y2EKq57nPmvw+znTegh/1BzXHXi9xX8g7Pus8vEQogbBZyD/nq+xa/G1oEG1E
    pTSWT0Z00DxlwrpTFMCV69QFGvG6S0/xznvv8p+cU+jXJ/iuIu+7xAUrHD2gZ9xCF0zlR5uHWD/5
    3EWOF1HyKv/hd0QNGTGnaMsbcjj6a/u+qg0NT5nwyBW8OeetHzKSW6z8Ag4HvxC8emXzkUOf6MX2
    1GlVGqh4GgOJyd+HeIuH5Soek1kIkqrZTq6qWPhoTkoTVvb91IVpnQxjPta+MvZOuDjDrs5GUIif
    WZpMqU2ywg9fBMu6MvC9TNDs6p4bZK24eexnpaFb7rlh6N8CAwEAAaMuMCwwDAYDVR0TAQH/BAIw
    ADAMBgNVHRMBAf8EAjAAMA4GA1UdDwEB/wQEAwIFoDANBgkqhkiG9w0BAQsFAAOCAQEAKuMMRH9K
    4HfsT1thxtexjUmFsJMUbHwZDjryE+1LMdxxQ566mryYI4Vt5gC8iN75nfh39jPHQWvXapl8850a
    a5n98WLGRIe1LNxQ+/am5x0X0a1Bcn10pICfHwU+AuTh7pG7BoEFxDSHWUhm3whttkUHh1PAFBnj
    1MepnDhD2GfbEtUl3+bD0mn0SAatMZEyiLNBfwjqt6/sb0bI0PHxy9O+EuvM3yxpJ413Idgl6s0d
    ePEeZb/9SXRDtk1hFYoj5MZ/7y67y8DyxoekJAXOButlInuCPWzTdZwYM3NBfuRM7Y6X3OiZMI+T
    RW8DGbkTA5wtI7YkSUG1LflUe9Q1mQ==
  )),
  MISMATCH => join('', qw(
    MIIDGjCCAgKgAwIBAgIBAzANBgkqhkiG9w0BAQUFADAnMQswCQYDVQQGEwJERTEYMBYGA1UEAwwP
    Q1QgSW50ZXJtZWRpYXRlMB4XDTI2MTIyNDA5MjgzMloXDTI3MDIyNDA5MjgzMlowJzELMAkGA1UE
    BhMCREUxGDAWBgNVBAMMD2xlYWYuY3QuZXhhbXBsZTCCASIwDQYJKoZIhvcNAQEBBQADggEPADCC
    AQoCggEBALilOp1y2EKq57nPmvw+znTegh/1BzXHXi9xX8g7Pus8vEQogbBZyD/nq+xa/G1oEG1E
    pTSWT0Z00DxlwrpTFMCV69QFGvG6S0/xznvv8p+cU+jXJ/iuIu+7xAUrHD2gZ9xCF0zlR5uHWD/5
    3EWOF1HyKv/hd0QNGTGnaMsbcjj6a/u+qg0NT5nwyBW8OeetHzKSW6z8Ag4HvxC8emXzkUOf6MX2
    1GlVGqh4GgOJyd+HeIuH5Soek1kIkqrZTq6qWPhoTkoTVvb91IVpnQxjPta+MvZOuDjDrs5GUIif
    WZpMqU2ywg9fBMu6MvC9TNDs6p4bZK24eexnpaFb7rlh6N8CAwEAAaNRME8wDAYDVR0TAQH/BAIw
    ADAOBgNVHQ8BAf8EBAMCBaAwEwYDVR0lBAwwCgYIKwYBBQUHAwEwGgYDVR0RBBMwEYIPbGVhZi5j
    dC5leGFtcGxlMA0GCSqGSIb3DQEBCwUAA4IBAQCN/eDLMNaH+OmlbvUoSB2ZIWFD8B78KZ8QnjmD
    KFGXqv9PPTgYJu6F78Fv6xttEaypDXyyyo4J6m4Y5Sl4CIbcF/xpF3CWOXaXn2YIvirSquUgjMhP
    al/Duba7D205Ak9VUq31GXI8m9pp6eI7n8hHzhAiVo/Qe4f5b/r1V/g9Z9yn/68b4wgp8fqG7fL7
    ak22wBqf0v/rMZ55Yl73UmB6s6x+qe1B/IbUqjYcuNZMZ/ftZouCoAM/DKHygeLaZY14aXk8N0xn
    VYyLuUnvenUhWpnKc4sBiqnas+Du9BntDUEY/IFa7/SxHSYumIF6Wl0rSzq6MGtod294RqTptUZg
  )),
  UTC1950 => join('', qw(
    MIIDGjCCAgKgAwIBAgIBBDANBgkqhkiG9w0BAQsFADAnMQswCQYDVQQGEwJERTEYMBYGA1UEAwwP
    Q1QgSW50ZXJtZWRpYXRlMB4XDTI2MTEwMTAwMDAwMFoXDTUwMDEwMTAwMDAwMFowJzELMAkGA1UE
    BhMCREUxGDAWBgNVBAMMD2xlYWYuY3QuZXhhbXBsZTCCASIwDQYJKoZIhvcNAQEBBQADggEPADCC
    AQoCggEBALilOp1y2EKq57nPmvw+znTegh/1BzXHXi9xX8g7Pus8vEQogbBZyD/nq+xa/G1oEG1E
    pTSWT0Z00DxlwrpTFMCV69QFGvG6S0/xznvv8p+cU+jXJ/iuIu+7xAUrHD2gZ9xCF0zlR5uHWD/5
    3EWOF1HyKv/hd0QNGTGnaMsbcjj6a/u+qg0NT5nwyBW8OeetHzKSW6z8Ag4HvxC8emXzkUOf6MX2
    1GlVGqh4GgOJyd+HeIuH5Soek1kIkqrZTq6qWPhoTkoTVvb91IVpnQxjPta+MvZOuDjDrs5GUIif
    WZpMqU2ywg9fBMu6MvC9TNDs6p4bZK24eexnpaFb7rlh6N8CAwEAAaNRME8wDAYDVR0TAQH/BAIw
    ADAOBgNVHQ8BAf8EBAMCBaAwEwYDVR0lBAwwCgYIKwYBBQUHAwEwGgYDVR0RBBMwEYIPbGVhZi5j
    dC5leGFtcGxlMA0GCSqGSIb3DQEBCwUAA4IBAQAgnAaOyavA9v30vU32urF90TEN0homfhZYJF4t
    OJgo893/azbx76Fhw/3NVm7NDZS+Cjq5M2cYVHhxaRlxcdZDaUalFqRo9i7ZJcRgPahdJm+OPQkB
    EpCqBRTcZrL19iTEc8Dd2wTmXxcKf+9ZsWjknCKxbmowdl3oKFdVTiDJay4F+V9gRCzaOeOqB0vP
    hVAOAkQ2BLw20mAlE9F4mzRaDL918xm7FJaM7O+j6gf7VYlfqvONtas8LYO/43WVUAY7x8HmsZZP
    5oo9vJRd6VY7nio1URL6o08ao3Bke1rHU3Bf2f98UCyH55VYDQy6M2fURD40KYqNPF2Bn9WD1NMi
  )),
  UTC2049 => join('', qw(
    MIIDGjCCAgKgAwIBAgIBBTANBgkqhkiG9w0BAQsFADAnMQswCQYDVQQGEwJERTEYMBYGA1UEAwwP
    Q1QgSW50ZXJtZWRpYXRlMB4XDTI2MTEwMTAwMDAwMFoXDTQ5MTIzMTIzNTk1OVowJzELMAkGA1UE
    BhMCREUxGDAWBgNVBAMMD2xlYWYuY3QuZXhhbXBsZTCCASIwDQYJKoZIhvcNAQEBBQADggEPADCC
    AQoCggEBALilOp1y2EKq57nPmvw+znTegh/1BzXHXi9xX8g7Pus8vEQogbBZyD/nq+xa/G1oEG1E
    pTSWT0Z00DxlwrpTFMCV69QFGvG6S0/xznvv8p+cU+jXJ/iuIu+7xAUrHD2gZ9xCF0zlR5uHWD/5
    3EWOF1HyKv/hd0QNGTGnaMsbcjj6a/u+qg0NT5nwyBW8OeetHzKSW6z8Ag4HvxC8emXzkUOf6MX2
    1GlVGqh4GgOJyd+HeIuH5Soek1kIkqrZTq6qWPhoTkoTVvb91IVpnQxjPta+MvZOuDjDrs5GUIif
    WZpMqU2ywg9fBMu6MvC9TNDs6p4bZK24eexnpaFb7rlh6N8CAwEAAaNRME8wDAYDVR0TAQH/BAIw
    ADAOBgNVHQ8BAf8EBAMCBaAwEwYDVR0lBAwwCgYIKwYBBQUHAwEwGgYDVR0RBBMwEYIPbGVhZi5j
    dC5leGFtcGxlMA0GCSqGSIb3DQEBCwUAA4IBAQA7/dEbBb6Wy0HdEVy4KRtm+OutHbYbeRZ3NtSe
    Gn5qhj4o7BsmIQTAQhKE/aCMC8pda1uq2N3nfyGVDj/9Fi25lii5b6CUqdEwxMqibbUfDqWmwbKZ
    RgM2J/fk/X8P/StxkLjCXF586gK3Ln8vfBsJxcpxuPUpsiXYBPOO0X/0l0npQ470/hB/mwabQEoK
    QT/66oymT7bOxNOazY2kkPshb0XM7S9Ksj4FDryc8s9Dtlpd1VhjkLgxDrGMlkPa3cgChiN9YEv9
    yq/8cnuDyzWyGiLBlDtUfiDKODnQeugSEmGEo5Ts3Wj9twgO++9m4yU2SdY4nK7Uvtjx7ydyrXc1
  )),
  GT2900 => join('', qw(
    MIIDHDCCAgSgAwIBAgIBBjANBgkqhkiG9w0BAQsFADAnMQswCQYDVQQGEwJERTEYMBYGA1UEAwwP
    Q1QgSW50ZXJtZWRpYXRlMCAXDTI2MTEwMTAwMDAwMFoYDzI5MDAwMTAxMDAwMDAwWjAnMQswCQYD
    VQQGEwJERTEYMBYGA1UEAwwPbGVhZi5jdC5leGFtcGxlMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8A
    MIIBCgKCAQEAuKU6nXLYQqrnuc+a/D7OdN6CH/UHNcdeL3FfyDs+6zy8RCiBsFnIP+er7Fr8bWgQ
    bUSlNJZPRnTQPGXCulMUwJXr1AUa8bpLT/HOe+/yn5xT6Ncn+K4i77vEBSscPaBn3EIXTOVHm4dY
    P/ncRY4XUfIq/+F3RA0ZMadoyxtyOPpr+76qDQ1PmfDIFbw5560fMpJbrPwCDge/ELx6ZfORQ5/o
    xfbUaVUaqHgaA4nJ34d4i4flKh6TWQiSqtlOrqpY+GhOShNW9v3UhWmdDGM+1r4y9k64OMOuzkZQ
    iJ9ZmkypTbLCD18Ey7oy8L1M0Ozqnhtkrbh57GeloVvuuWHo3wIDAQABo1EwTzAMBgNVHRMBAf8E
    AjAAMA4GA1UdDwEB/wQEAwIFoDATBgNVHSUEDDAKBggrBgEFBQcDATAaBgNVHREEEzARgg9sZWFm
    LmN0LmV4YW1wbGUwDQYJKoZIhvcNAQELBQADggEBABVreugVzTlD56ZJD9LgHVpVvrRvbTpJrPVx
    wGecN8fWNNM2HR3Fxkzqpc/MEIN3zPo06yRhOdY5xZCMvt1SwyL6NgTZMN88t9SV1+hUE74hBjhO
    7qWa7bfjK5rWY53Mmi+l2GQsdpQ5N9CxiN3UzsPAMoTGw6LNIbv7JLDPnKePsQjm7ZJkpUqJRAor
    hemAiE42DrLulFr+KaoVpR+t1T1U6iNgfAXD9e8pKVOWGvlHhtCAdKVP6pLYGLTs+fvDBhB5Rm6Q
    wsIkJce2qejOPt3U7j+d/1B3/De/daq3pe/7/idzzfWVJTn7RPqufXiYE77GWFCYylwFn/7dmxti
    eug=
  )),
  NEGSERIAL => join('', qw(
    MIIDGzCCAgOgAwIBAgIC/wEwDQYJKoZIhvcNAQELBQAwJzELMAkGA1UEBhMCREUxGDAWBgNVBAMM
    D0NUIEludGVybWVkaWF0ZTAeFw0yNjEyMjQwOTI4MzJaFw0yNzAyMjQwOTI4MzJaMCcxCzAJBgNV
    BAYTAkRFMRgwFgYDVQQDDA9sZWFmLmN0LmV4YW1wbGUwggEiMA0GCSqGSIb3DQEBAQUAA4IBDwAw
    ggEKAoIBAQC4pTqdcthCque5z5r8Ps503oIf9Qc1x14vcV/IOz7rPLxEKIGwWcg/56vsWvxtaBBt
    RKU0lk9GdNA8ZcK6UxTAlevUBRrxuktP8c577/KfnFPo1yf4riLvu8QFKxw9oGfcQhdM5Uebh1g/
    +dxFjhdR8ir/4XdEDRkxp2jLG3I4+mv7vqoNDU+Z8MgVvDnnrR8yklus/AIOB78QvHpl85FDn+jF
    9tRpVRqoeBoDicnfh3iLh+UqHpNZCJKq2U6uqlj4aE5KE1b2/dSFaZ0MYz7WvjL2Trg4w67ORlCI
    n1maTKlNssIPXwTLujLwvUzQ7OqeG2StuHnsZ6WhW+65YejfAgMBAAGjUTBPMAwGA1UdEwEB/wQC
    MAAwDgYDVR0PAQH/BAQDAgWgMBMGA1UdJQQMMAoGCCsGAQUFBwMBMBoGA1UdEQQTMBGCD2xlYWYu
    Y3QuZXhhbXBsZTANBgkqhkiG9w0BAQsFAAOCAQEAOBsCC5iQXTsQo6NPRRgdZkO9e8Pzy4AsrOrp
    9hYjZEAFmpty6tScpQ8l8yW7yKBUOTRiEPTMPXH36lCtA4QPy79dEcNvdkHhs6M+JG+SPCAlZ5jO
    /pUBwVlBbJPuhpoDDH5TRj2MEtGszYgFIje6dRyG2tY2u0DmGL0IAztLTBn0om0Ir+yqBDkmNNFR
    ax2CA87LARWD9pyS+YtH0y6s+9dMC0zB50qGm2vrIyzHOM0B0O1uJBQd9RvIogT0EppIcJUCHhKZ
    WvCjv3qbDe3iKY2qdDEytrEpGeL1Y/c2R5OBoX93CAq9y6fadUc5P3215HdeD5ryDXDGd1TTbVOm
    dw==
  )),
  V1EXT => join('', qw(
    MIIDFTCCAf0CAQcwDQYJKoZIhvcNAQELBQAwJzELMAkGA1UEBhMCREUxGDAWBgNVBAMMD0NUIElu
    dGVybWVkaWF0ZTAeFw0yNjEyMjQwOTI4MzJaFw0yNzAyMjQwOTI4MzJaMCcxCzAJBgNVBAYTAkRF
    MRgwFgYDVQQDDA9sZWFmLmN0LmV4YW1wbGUwggEiMA0GCSqGSIb3DQEBAQUAA4IBDwAwggEKAoIB
    AQC4pTqdcthCque5z5r8Ps503oIf9Qc1x14vcV/IOz7rPLxEKIGwWcg/56vsWvxtaBBtRKU0lk9G
    dNA8ZcK6UxTAlevUBRrxuktP8c577/KfnFPo1yf4riLvu8QFKxw9oGfcQhdM5Uebh1g/+dxFjhdR
    8ir/4XdEDRkxp2jLG3I4+mv7vqoNDU+Z8MgVvDnnrR8yklus/AIOB78QvHpl85FDn+jF9tRpVRqo
    eBoDicnfh3iLh+UqHpNZCJKq2U6uqlj4aE5KE1b2/dSFaZ0MYz7WvjL2Trg4w67ORlCIn1maTKlN
    ssIPXwTLujLwvUzQ7OqeG2StuHnsZ6WhW+65YejfAgMBAAGjUTBPMAwGA1UdEwEB/wQCMAAwDgYD
    VR0PAQH/BAQDAgWgMBMGA1UdJQQMMAoGCCsGAQUFBwMBMBoGA1UdEQQTMBGCD2xlYWYuY3QuZXhh
    bXBsZTANBgkqhkiG9w0BAQsFAAOCAQEAOd7HDIQPA0lwAC9wfvVZtGAmOea+K+3QSERDgNx1cKWf
    qDHPjPQvBCnK5Mvgs8L4257PD1BjMSOAQdRLVD4oHHvdl+CInkrJuv/a3WHjNd+FooUaq9DdV4hC
    +rTs4nSwroMqB83GFahfUgDFa05rQThk2wSYPKG2TXLVkHahjrpLEu96+a66UvL962pZcMo1FTKK
    WTFGUoxDdAueEkreziO8gbq7VqbOEDd9bPAggGSNYdKg8k/kLn/3SE41pB3TWuCsD1ZO/2fD/OkC
    hFdBxWBMUpjPO89zsEWUEhHY1Lyk/aBcQXKkWVhVrp2p7SHz4e+0t7tqvhBVsTBv+g3hBw==
  )),
  WILDCOUK => join('', qw(
    MIIDCjCCAfKgAwIBAgIBCDANBgkqhkiG9w0BAQsFADAnMQswCQYDVQQGEwJERTEYMBYGA1UEAwwP
    Q1QgSW50ZXJtZWRpYXRlMB4XDTI2MTIyNDA5MjgzMloXDTI3MDIyNDA5MjgzMlowHzELMAkGA1UE
    BhMCREUxEDAOBgNVBAMMByouY28udWswggEiMA0GCSqGSIb3DQEBAQUAA4IBDwAwggEKAoIBAQC4
    pTqdcthCque5z5r8Ps503oIf9Qc1x14vcV/IOz7rPLxEKIGwWcg/56vsWvxtaBBtRKU0lk9GdNA8
    ZcK6UxTAlevUBRrxuktP8c577/KfnFPo1yf4riLvu8QFKxw9oGfcQhdM5Uebh1g/+dxFjhdR8ir/
    4XdEDRkxp2jLG3I4+mv7vqoNDU+Z8MgVvDnnrR8yklus/AIOB78QvHpl85FDn+jF9tRpVRqoeBoD
    icnfh3iLh+UqHpNZCJKq2U6uqlj4aE5KE1b2/dSFaZ0MYz7WvjL2Trg4w67ORlCIn1maTKlNssIP
    XwTLujLwvUzQ7OqeG2StuHnsZ6WhW+65YejfAgMBAAGjSTBHMAwGA1UdEwEB/wQCMAAwDgYDVR0P
    AQH/BAQDAgWgMBMGA1UdJQQMMAoGCCsGAQUFBwMBMBIGA1UdEQQLMAmCByouY28udWswDQYJKoZI
    hvcNAQELBQADggEBALdYWs+OBbAGTEVckRKk7MA8HXJ3Rhs1F7DAi89df7JeOvzxsITFd8x/Ufp2
    JkSW+hb2MoI2Jb9Ai8CbIvlvdgNszvQwPB/zF+3UoKxupFGLVV8J4Ye2SSJ9ld1ao+f3EdItL6O2
    deXXYHxDpNm/zw77aPP07hSj+y+hEp0/TgHITayYjHzCMVB8qI5EmZZPPrllRDRl2gOX2N21fqxN
    netkKXyAEUFfiXZ5Zc/Pi08I/zBrFdvfG70bSB/P/oKuLn7wLeCFNaDmqHtIVIzqWm+rJXAFRFpw
    Y9mlBd6dl0GmKwXsGp0gxXBpJ0mwvbWxDAw5w0jU7/1uYoMZU2/mCeE=
  )),
);
my %D = map { $_ => MIME::Base64::decode( $FX{$_} ) } keys %FX;

# --- L1: inner/outer signatureAlgorithm mismatch ---------------------------
is( main::_sigalg_mismatch( $D{GOOD} ),     0, 'L1: matching inner/outer sigAlg -> 0' );
is( main::_sigalg_mismatch( $D{MISMATCH} ), 1, 'L1: inner sha1RSA vs outer sha256RSA -> 1' );

# --- L2: duplicate extension / structural lints ----------------------------
is( main::_dup_ext_oid( $D{GOOD} ), undef,        'L2: no duplicate extension' );
is( main::_dup_ext_oid( $D{DUP} ),  '2.5.29.19',  'L2: duplicate basicConstraints detected' );
{
  my @w = main::_cert_struct_lints( $D{NEGSERIAL}, undef );
  ok( ( grep { /serial number is negative/ } @w ), 'L2: negative serial flagged' );
}
{
  my @w = main::_cert_struct_lints( $D{V1EXT}, undef );
  ok( ( grep { /v1 certificate that carries v3 extensions/ } @w ), 'L2: v1-with-extensions flagged' );
}

# --- L3: validity dates parsed from the DER with RFC 5280 semantics --------
{
  my ( $nb, $na ) = main::_der_validity( $D{UTC1950} );
  ok( defined $na, 'L3: UTCTime notAfter parsed' );
  my @g = gmtime($na); is( $g[5] + 1900, 1950, 'L3: UTCTime YY=50 -> 1950 (not 2050)' );
}
{
  my ( $nb, $na ) = main::_der_validity( $D{UTC2049} );
  my @g = gmtime($na); is( $g[5] + 1900, 2049, 'L3: UTCTime YY=49 -> 2049' );
}
{
  my ( $nb, $na ) = main::_der_validity( $D{GT2900} );
  my @g = gmtime($na); is( $g[5] + 1900, 2900, 'L3: GeneralizedTime 2900 -> 2900 (not 1000)' );
}
# direct unit tests of the time converter
is( main::_asn1_time_epoch( 0x17, '491231235959Z' ), Time::Local::timegm(59,59,23,31,11,2049), 'L3: UTC 49 pivots to 2049' );
is( main::_asn1_time_epoch( 0x17, '500101000000Z' ), Time::Local::timegm(0,0,0,1,0,1950),      'L3: UTC 50 pivots to 1950' );
is( main::_asn1_time_epoch( 0x18, '29000101000000Z'), Time::Local::timegm(0,0,0,1,0,2900),     'L3: GeneralizedTime keeps its 4-digit year' );
is( main::_asn1_time_epoch( 0x17, '2612010000Z' ),   undef, 'L3: UTCTime without seconds rejected' );
is( main::_asn1_time_epoch( 0x17, '261332000000Z' ), undef, 'L3: month 13 rejected' );

# --- M3: identity is SAN-only; CN is never a positive match ----------------
is_deeply( [ main::identity_match( 'a.ct.example', ['*.ct.example'], [], undef, 0 ) ],
           [ 1, 'san-dns' ], 'M3: wildcard dNSName SAN matches one label' );
is_deeply( [ main::identity_match( 'a.b.ct.example', ['*.ct.example'], [], undef, 0 ) ],
           [ 0, 'none' ], 'M3: wildcard does not span two labels' );
is_deeply( [ main::identity_match( 'host.example', [], [], 'host.example', 0 ) ],
           [ 0, 'cn-ref' ], 'M3: a CN-only would-be match is reported as a reference, not a match' );
is_deeply( [ main::identity_match( 'host.example', [], [], 'host.example', 1 ) ],
           [ 0, 'none' ], 'M3: strict mode suppresses even the CN reference' );
is_deeply( [ main::identity_match( 'host.example', ['other.example'], [], 'host.example', 0 ) ],
           [ 0, 'cn-ref' ], 'M3: CN reference shown even when a (non-matching) SAN exists' );
is( ( main::identity_match( '192.0.2.10', [], ['192.0.2.10'], undef, 0 ) )[1], 'san-ip', 'M3: IP SAN match' );

# --- L8: wildcard-on-registry-suffix advisory ------------------------------
is( main::_wildcard_suffix_risk('*.com'),         'com',   'L8: *.com flagged' );
is( main::_wildcard_suffix_risk('*.example'),     'example','L8: *.single-label flagged' );
is( main::_wildcard_suffix_risk('*.co.uk'),       'co.uk', 'L8: *.co.uk (known 2-level) flagged' );
is( main::_wildcard_suffix_risk('*.example.com'), undef,   'L8: ordinary *.example.com not flagged' );
is( main::_wildcard_suffix_risk('*.foo.co.uk'),   undef,   'L8: *.foo.co.uk (3 labels) not flagged' );
is( main::_wildcard_suffix_risk('host.example'),  undef,   'L8: non-wildcard not flagged' );

# --- M4: the Overall-assessment model folds in cautions --------------------
{
  our %REQ_LEAF_VERDICTS;
  local %REQ_LEAF_VERDICTS = ( main::_fp($D{GOOD}) => { validity => 'valid', hygiene => 1 } );
  my $m = main::_combined_verdict_model( $D{GOOD}, [ { verdict => 'TRUSTED', vstate => 'trusted' } ], '' );
  is( $m->{worst}, 1, 'M4: a hygiene warning pulls the aggregate to caution' );
  like( $m->{label}, qr/VALID WITH CAUTIONS/, 'M4: ... labelled VALID WITH CAUTIONS' );
}
{
  our %REQ_LEAF_VERDICTS;
  local %REQ_LEAF_VERDICTS = ( main::_fp($D{GOOD}) => { validity => 'valid', path_warn => 'caution: Certificate policies' } );
  my $m = main::_combined_verdict_model( $D{GOOD}, [ { verdict => 'TRUSTED', vstate => 'trusted' } ], '' );
  is( $m->{worst}, 1, 'M4: an RFC 5280 path-validation caution pulls the aggregate to caution' );
  my ($d) = grep { $_->[0] eq 'Path validation' } @{ $m->{dims} };
  is( $d->[2], 'caution: Certificate policies (see Path validation)', 'M4: ... and the row names the check and the heading to look at' );
}
{
  our %REQ_LEAF_VERDICTS;
  local %REQ_LEAF_VERDICTS = ( main::_fp($D{GOOD}) => { validity => 'valid' } );
  my $m = main::_combined_verdict_model( $D{GOOD}, [ { verdict => 'TRUSTED', vstate => 'trusted' } ], '' );
  like( $m->{label}, qr/all checks passed/, 'M4: a clean leaf still reads "all checks passed"' );
}

# --- M5: a present-but-unverifying issuer reads as a signature failure ------
{
  our %REQ_LEAF_VERDICTS;
  local %REQ_LEAF_VERDICTS = ( main::_fp($D{GOOD}) => { validity => 'valid', sig_invalid => 1 } );
  my $m = main::_combined_verdict_model( $D{GOOD}, [ { verdict => 'UNTRUSTED', vstate => 'untrusted' } ], '' );
  is( $m->{worst}, 0, 'M5: sig_invalid makes the trust dimension a failure' );
  like( $m->{dims}[0][2], qr/signature does NOT verify/, 'M5: ... with a signature-failure label' );
}

# --- M1: the SSH cipher test is gated on a same-origin POST -----------------
{
  my $src = do { local $/; open my $fh, '<', "$FindBin::Bin/../decode_cer.mpl" or die; <$fh> };
  my ($body) = $src =~ /sub ssh_audit_page\s*\{(.*?)\n\}/s;
  ok( defined $body && $body =~ /unless\s+\$REQ_WRITE_OK/,
      'M1: ssh_audit_page refuses unless $REQ_WRITE_OK (same-origin POST)' );
}

# --- M2: the CSR-mail From (always Cc'd) must satisfy the recipient allow-list
SKIP: {
  my $ok = eval {
    main::load_decls( map { "sub $_" } qw(
      _mail_collect _hdr_clean _addr_ok _addr_list_ok _rcpt_allowed _csv_list
      _csr_mail_sender_domains safe_name _mail_addr_len_ok ) );
    1;
  };
  skip "mail helpers not loadable: $@", 3 unless $ok;
  no warnings 'redefine';
  *main::_csr_pem_parses  = sub { 1 };
  *main::_csr_text_summary = sub { ( undef, undef, 'mailtest.example', [] ) };
  our ( $CSR_MAIL_RECIPIENTS, $CSR_MAIL_SENDER_DOMAINS, $CSR_MAIL_MAX_RCPT,
        $SMTP_REPLY_TO, $SMTP_ENVELOPE_FROM );
  local $CSR_MAIL_RECIPIENTS    = 'pki@acme.com';
  local $CSR_MAIL_SENDER_DOMAINS = '';
  local $CSR_MAIL_MAX_RCPT      = 5;
  local $SMTP_REPLY_TO          = 'from';
  local $SMTP_ENVELOPE_FROM     = 'noreply@acme.com';
  my $pem = "-----BEGIN CERTIFICATE REQUEST-----\nAAAA\n-----END CERTIFICATE REQUEST-----\n";

  { package MockQ; sub new { my($c,$h)=@_; bless {%$h}, $c } sub param { $_[0]{$_[1]} } }
  my $q_bad = MockQ->new({ p_mail_from=>'victim@external.example', p_mail_to=>'pki@acme.com',
                           p_mail_subject=>'x', p_mail_body=>'y' });
  my ( $f, $err ) = main::_mail_collect( $q_bad, $pem );
  ok( !$f && $err =~ /From address is sent a copy/,
      'M2: a non-allow-listed From (Cc) is rejected' );

  my $q_ok = MockQ->new({ p_mail_from=>'pki@acme.com', p_mail_to=>'pki@acme.com',
                          p_mail_subject=>'x', p_mail_body=>'y' });
  my ( $f2, $err2 ) = main::_mail_collect( $q_ok, $pem );
  ok( $f2 && !$err2, 'M2: an allow-listed From is accepted' );

  # sender-domain mode constrains From by domain, so the free-form allow-list
  # rule does not apply there.
  local $CSR_MAIL_SENDER_DOMAINS = 'acme.com';
  my $q_dom = MockQ->new({ p_mail_fromlocal=>'noreply', p_mail_fromdomain=>'acme.com',
                           p_mail_to=>'pki@acme.com', p_mail_subject=>'x', p_mail_body=>'y' });
  my ( $f3, $err3 ) = main::_mail_collect( $q_dom, $pem );
  ok( $f3 && !$err3, 'M2: sender-domain mode is unaffected by the From allow-list rule' );
}

done_testing();
