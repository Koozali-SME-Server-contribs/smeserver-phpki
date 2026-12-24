package esmith::PHPKI;

use strict;
use warnings;
use Time::Piece;
use Time::Seconds;
use File::Spec;
use esmith::ConfigDB;

our $VERSION = '1.00';

sub new {
    my ( $class, %args ) = @_;

    my $store_dir = $args{store_dir} || _detect_store_dir();
    ($store_dir) = ( $store_dir =~ m{^(/[a-zA-Z0-9._/\-]+)$} )
        or die "Invalid store_dir path\n";
    $store_dir =~ s{/+$}{};

    my $self = {
        store_dir  => $store_dir,
        index_file => $args{index_file} || "$store_dir/index.txt",
        ca_cert    => $args{ca_cert}    || "$store_dir/certs/cacert.pem",
        certs_dir  => $args{certs_dir}  || "$store_dir/certs",
        priv_dir   => $args{priv_dir}   || "$store_dir/private",
        openssl    => $args{openssl}    || '/usr/bin/openssl',
    };

    return bless $self, $class;
}

# Read $config['store_dir'] from phpki config.php if available, else default SME path
sub _detect_store_dir {
    my $cfg = '/opt/phpki/config.php';
    if ( -r $cfg && open( my $fh, '<', $cfg ) ) {
        while ( my $line = <$fh> ) {
            if ( $line =~ /\$config\s*\[\s*['"]store_dir['"]\s*\]\s*=\s*['"]([^'"]+)['"]/ ) {
                my $dir = $1;
                $dir =~ s{/+$}{};
                close $fh;
                return -d "$dir/CA" ? "$dir/CA" : $dir;
            }
        }
        close $fh;
    }
    return '/opt/phpki/phpki-store/CA';
}

# Parse OpenSSL index.txt:
# status \t expiration(YYMMDDHHMMSSZ or YYYYMMDDHHMMSSZ) \t revocation \t serial \t filename \t subject
sub list_index_entries {
    my ($self) = @_;
    my @entries;

    open( my $fh, '<', $self->{index_file} )
        or return \@entries;

    while ( my $line = <$fh> ) {
        chomp $line;
        next if $line eq '' || $line =~ /^\s*#/;

        my @cols = split( /\t/, $line, 6 );
        next unless @cols == 6;

        my ( $status, $exp_raw, $rev_raw, $serial, $filename, $subject ) = @cols;
        my ($cn) = ( $subject =~ m{/CN=([^/]+)} );
        $cn //= '';

        my $exp_epoch = _parse_asn1_time($exp_raw);

        push @entries, {
            status      => $status,        # 'V' valid, 'R' revoked, 'E' expired
            expires_raw => $exp_raw,
            expires_ts  => $exp_epoch,
            revoked_raw => $rev_raw,
            serial      => $serial,
            filename    => $filename,
            subject     => $subject,
            cn          => $cn,
        };
    }
    close $fh;

    return \@entries;
}

# Return the most recent entry (by index order) matching a CN / username
sub get_last_user_entry {
    my ( $self, $user ) = @_;
    return undef unless defined $user && $user ne '';

    my $entries = $self->list_index_entries();
    my $last;
    for my $e (@$entries) {
        if ( $e->{cn} eq $user ) {
            $last = $e;
        }
    }
    return $last;
}

# Return the most recent non-revoked, non-expired entry matching a CN / username
sub get_last_valid_user_entry {
    my ( $self, $user, $now_ts ) = @_;
    return undef unless defined $user && $user ne '';
    $now_ts //= time();

    my $entries = $self->list_index_entries();
    my $best;
    for my $e (@$entries) {
        next unless $e->{cn} eq $user;
        next unless $e->{status} eq 'V';
        next if defined $e->{expires_ts} && $e->{expires_ts} <= $now_ts;
        $best = $e;
    }
    return $best;
}

# List available key/certificate bases (serials & CNs) present on disk
sub list_available_keys {
    my ($self) = @_;
    my @keys;

    opendir( my $dh, $self->{priv_dir} ) or return \@keys;
    my @files = sort grep { /-key\.pem$|\.pem$|\.key$/ && -f "$self->{priv_dir}/$_" } readdir($dh);
    closedir($dh);

    for my $f (@files) {
        ($f) = ( $f =~ /^([a-zA-Z0-9._-]+)$/ ) or next;
        next if $f eq 'cakey.pem';
        my $base = $f;
        $base =~ s/(?:-key)?\.(?:pem|key)$//;
        push @keys, {
            name     => $base,
            key_file => "$self->{priv_dir}/$f",
        };
    }
    return \@keys;
}

# Resolve cert/key file path for a serial, CN, or entry hashref
sub _resolve_cert_path {
    my ( $self, $target ) = @_;
    my $serial = ref($target) eq 'HASH' ? $target->{serial} : $target;
    if ( !ref($target) && $target !~ /^[0-9A-Fa-f]+$/ ) {
        my $entry = $self->get_last_valid_user_entry($target);
        return undef unless $entry;
        $serial = $entry->{serial};
    }
    ($serial) = ( $serial =~ /^([0-9A-Fa-f]+)$/ ) or return undef;

    for my $cand (
        "$self->{store_dir}/newcerts/$serial.pem",
        "$self->{certs_dir}/$serial.pem",
        "$self->{certs_dir}/$serial.crt",
    ) {
        return $cand if -f $cand;
    }
    return undef;
}

sub _resolve_key_path {
    my ( $self, $target ) = @_;
    my $serial = ref($target) eq 'HASH' ? $target->{serial} : $target;
    if ( !ref($target) && $target !~ /^[0-9A-Fa-f]+$/ ) {
        my $entry = $self->get_last_valid_user_entry($target);
        return undef unless $entry;
        $serial = $entry->{serial};
    }
    ($serial) = ( $serial =~ /^([0-9A-Fa-f]+)$/ ) or return undef;

    for my $cand (
        "$self->{priv_dir}/$serial.pem",
        "$self->{priv_dir}/$serial-key.pem",
        "$self->{priv_dir}/$serial.key",
    ) {
        return $cand if -f $cand;
    }
    return undef;
}

# Read CA certificate / public key PEM
sub get_ca_cert {
    my ($self) = @_;
    return _slurp( $self->{ca_cert} );
}

sub get_ca_pubkey {
    my ($self) = @_;
    return _run_capture( $self->{openssl}, 'x509', '-in', $self->{ca_cert}, '-pubkey', '-noout' );
}

# Read user/host private key PEM (unencrypted)
sub get_private_key {
    my ( $self, $target ) = @_;
    my $path = $self->_resolve_key_path($target) or return undef;
    return _slurp($path);
}

# Extract user/host public key PEM from its certificate
sub get_public_key {
    my ( $self, $target ) = @_;
    my $cert = $self->_resolve_cert_path($target) or return undef;
    return _run_capture( $self->{openssl}, 'x509', '-in', $cert, '-pubkey', '-noout' );
}

# Verify certificate extensions and usage for a profile ('ipsec', 'openvpn_server', 'openvpn_client')
sub verify_cert_for_profile {
    my ( $self, $target, $profile ) = @_;
    $profile ||= 'ipsec';

    my $cert = $self->_resolve_cert_path($target)
        or return ( 0, ['Certificate file not found'] );

    my $text = _run_capture( $self->{openssl}, 'x509', '-in', $cert, '-noout', '-text' );
    return ( 0, ['Unable to parse certificate with openssl'] ) unless defined $text;

    my @errors;

    # Check key matches certificate if private key exists
    if ( my $key = $self->_resolve_key_path($target) ) {
        my $c_pub = _run_capture( $self->{openssl}, 'x509', '-in', $cert, '-pubkey', '-noout' ) || '';
        my $k_pub = _run_capture( $self->{openssl}, 'pkey', '-in', $key, '-passin', 'pass:', '-pubout' ) || '';
        if ( $k_pub eq '' ) {
            push @errors, 'Private key is missing or protected by a passphrase';
        }
        elsif ( $c_pub ne $k_pub ) {
            push @errors, 'Private key does not match certificate public key';
        }
    }

    # Ensure it is not a CA certificate
    if ( $text =~ /CA:TRUE/i ) {
        push @errors, 'Certificate is a CA certificate (CA:TRUE), not an end-entity certificate';
    }

    # Check Key Usage & Extended Key Usage per profile
    if ( $profile eq 'ipsec' ) {
        push @errors, 'Missing Digital Signature in Key Usage'
            unless $text =~ /Digital Signature/i;
        push @errors, 'Missing TLS Web Server/Client Authentication or IPsec EKU'
            unless $text =~ /(?:TLS Web Server Authentication|TLS Web Client Authentication|IPSec|IKE Intermediate)/i;
        push @errors, 'Missing Subject Alternative Name (SAN) recommended for IKEv2 rightid'
            unless $text =~ /X509v3 Subject Alternative Name:/i;
    }
    elsif ( $profile eq 'openvpn_server' ) {
        push @errors, 'Missing TLS Web Server Authentication in Extended Key Usage'
            unless $text =~ /TLS Web Server Authentication/i;
        push @errors, 'Missing Digital Signature or Key Encipherment in Key Usage'
            unless $text =~ /(?:Digital Signature|Key Encipherment)/i;
    }
    elsif ( $profile eq 'openvpn_client' ) {
        push @errors, 'Missing TLS Web Client Authentication in Extended Key Usage'
            unless $text =~ /TLS Web Client Authentication/i;
        push @errors, 'Missing Digital Signature in Key Usage'
            unless $text =~ /Digital Signature/i;
    }

    return ( @errors == 0 ? 1 : 0, \@errors );
}

# Build a PKCS#12 file from the user's latest valid cert + private key + CA cert
sub create_pkcs12 {
    my ( $self, %args ) = @_;
    my $user     = $args{user}     or die "Missing 'user'\n";
    my $out_file = $args{out_file} or die "Missing 'out_file'\n";
    my $pw_file  = $args{pw_file};
    my $nickname = $args{nickname} || $user;

    ($out_file) = ( $out_file =~ m{^(/[a-zA-Z0-9._/\-]+)$} )
        or die "Invalid out_file\n";
    ($nickname) = ( $nickname =~ /^([a-zA-Z0-9._\-@ ]+)$/ )
        or die "Invalid nickname\n";

    my $passout = 'pass:';
    if ( defined $pw_file && $pw_file ne '' ) {
        ($pw_file) = ( $pw_file =~ m{^(/[a-zA-Z0-9._/\-]+)$} )
            or die "Invalid pw_file\n";
        $passout = "file:$pw_file";
    }

    my ($out_dir) = ( $out_file =~ m{^(.*)/[^/]+$} );
    if ( defined $out_dir && $out_dir ne '' && !-d $out_dir ) {
        mkdir( $out_dir, 0700 ) or die "Cannot create directory $out_dir: $!\n";
    }

    my $entry = $self->get_last_valid_user_entry($user)
        or die "No valid certificate found for '$user'\n";

    my $cert = $self->_resolve_cert_path($entry)
        or die "Certificate file missing for serial $entry->{serial}\n";
    my $key  = $self->_resolve_key_path($entry)
        or die "Private key file missing for serial $entry->{serial}\n";

    my @cmd = (
        $self->{openssl}, 'pkcs12', '-export',
        '-in',       $cert,
        '-inkey',    $key,
        '-certfile', $self->{ca_cert},
        '-name',     $nickname,
        '-out',      $out_file,
        '-passin',   'pass:',
        '-passout',  $passout,
    );

    my $old_umask = umask(0077);
    my $rc = system(@cmd);
    umask($old_umask);

    return $rc == 0 ? 1 : 0;
}

# Check if phpki is installed and configured
sub is_phpki_available {
    my ($self) = @_;
    return ( -d $self->{store_dir} && -r $self->{ca_cert} ) ? 1 : 0;
}

sub create_cert {
    my ( $self, %args ) = @_;
    my $domain = 'localhost';
    eval {
        require esmith::ConfigDB;
        my $cdb = esmith::ConfigDB->open_ro();
        $domain = $cdb->get_value('DomainName') || 'localhost' if $cdb;
    };
    my $email     = $args{email}     || "admin\@$domain";
    my $phpki_cfg    = $self->_get_phpki_config();
    my $default_days = ( $phpki_cfg->{expiry} && $phpki_cfg->{expiry} =~ /^\d+$/ )
                     ? $phpki_cfg->{expiry} * 365
                     : 3650;
    my $cn        = $args{cn}        or die "Missing 'cn'\n";
    my $cert_type = $args{cert_type} || 'vpn_server_ext';
    my $days      = $args{days}      || $default_days;
    my $key_bits  = $args{key_bits}  || $phpki_cfg->{keysize} || 4096;
    my $passwd    = $args{passwd}    // '';
    my $ca_pass   = $phpki_cfg->{ca_pwd} // '';

    # normalize name of sections
    $cert_type .= '_ext' if $cert_type =~ /^(vpn_server|vpn_client|vpn_client_server)$/;

    return undef unless -d $self->{store_dir} && -r $self->{ca_cert};

    my $store     = $self->{store_dir};
    ( my $base_dir = $store ) =~ s{/CA/?$}{};
    my $cnf       = "$base_dir/config/openssl.cnf";
    my $serial_f  = "$store/serial";
    my $priv_dir  = "$store/private";
    my $certs_dir = "$store/newcerts";

    return undef unless -r $cnf && -r $serial_f;

    # Lire le prochain numéro de série (ex: 05) avant signature
    my $serial = _slurp($serial_f);
    $serial =~ s/\s+//g;
    return undef unless $serial =~ /^[0-9A-Fa-f]+$/;

    my $key_out  = "$priv_dir/${serial}.pem";
    my $csr_tmp  = "/tmp/phpki_req_${serial}_$$.csr";
    my $cert_out = "$certs_dir/${serial}.pem";

    # Récupération du Subject de base de la CA (C, ST, L, O, OU)
    my $ca_subj = _run_capture(
        '/usr/bin/openssl', 'x509', '-in', $self->{ca_cert}, '-noout', '-subject', '-nameopt', 'RFC2253'
    );
    my %dn = ( C => 'CA', ST => 'Quebec', L => 'Quebec', O => 'SME Server', OU => 'VPN' );
    if ( defined $ca_subj ) {
        for my $part ( split /,/, $ca_subj ) {
            if ( $part =~ /\b(C|ST|L|O|OU)=([^,\n]+)/ ) {
                $dn{$1} = $2;
            }
        }
    }

    my $subj = "/C=$dn{C}/ST=$dn{ST}/L=$dn{L}/O=$dn{O}/OU=$dn{OU}/CN=$cn";
    $subj   .= "/emailAddress=$email" if length $email;

    # 1. Génération de la clé privée + CSR
    my $old_umask = umask(0077);
    my @req_cmd = (
        '/usr/bin/openssl', 'req', '-new',
        '-newkey', 'rsa:2048',
        '-config', $cnf,
        '-subj',   $subj,
        '-keyout', $key_out,
        '-out',    $csr_tmp,
    );
    push @req_cmd, ( length $passwd ? ( '-passout', "pass:$passwd" ) : ('-nodes') );

    my $out_req = _run_capture(@req_cmd);
    umask($old_umask);

    if ( !defined $out_req || !-r $csr_tmp ) {
        unlink $key_out, $csr_tmp;
        warn "PHPKI create_cert req failed: $out_req\n";
        return undef;
    }

    # 2. Signature par la CA PHPki (met à jour index.txt et incrémente serial)
    my @ca_cmd = (
        '/usr/bin/openssl', 'ca', '-batch',
        '-config',     $cnf,
        '-extensions', $cert_type,
        '-days',       $days,
        '-in',         $csr_tmp,
        '-out',        $cert_out,
    );
    push @ca_cmd, ( '-passin', "pass:$ca_pass" ) if length $ca_pass;

    my $out_ca = _run_capture(@ca_cmd);
    unlink $csr_tmp;

    if ( !defined $out_ca || !-r $cert_out ) {
        unlink $key_out, $cert_out;
        warn "PHPKI create_cert ca failed: $out_ca\n";
        return undef;
    }

    # Permissions compatibles PHPki (apache/www) et root
    chmod 0640, $key_out;
    chmod 0644, $cert_out;

    return $serial;
}

sub _parse_asn1_time {
    my ($raw) = @_;
    return undef unless defined $raw;

    if ( $raw =~ /^(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})Z$/ ) {
        my $year = $1 >= 50 ? "19$1" : "20$1";
        my $t = eval { Time::Piece->strptime( "$year$2$3$4$5$6", '%Y%m%d%H%M%S' ) };
        return $t ? $t->epoch : undef;
    }

    if ( $raw =~ /^(\d{14})Z$/ ) {
        my $t = eval { Time::Piece->strptime( $1, '%Y%m%d%H%M%S' ) };
        return $t ? $t->epoch : undef;
    }

    if ( $raw =~ /^(\d{14})Z$/ ) {
        my $t = eval { Time::Piece->strptime( $1, '%Y%m%d%H%M%S' ) };
        return $t ? $t->epoch : undef;
    }

    return undef;
}

sub _slurp {
    my ($path) = @_;
    return undef unless defined $path && -r $path;
    open( my $fh, '<', $path ) or return undef;
    local $/;
    my $data = <$fh>;
    close $fh;
    return $data;
}

sub _run_capture {
    my (@cmd) = @_;
    open( my $fh, '-|', @cmd ) or return undef;
    local $/;
    my $out = <$fh>;
    my $ok  = close $fh;
    return $ok ? $out : undef;
}

sub _get_phpki_config {
    my ($self) = @_;
    ( my $base_dir = $self->{store_dir} ) =~ s{/CA/?$}{};
    my $cfg = "$base_dir/config/config.php";
    return {} unless -r $cfg;

    my $txt = _slurp($cfg) // '';
    my %conf;
    while ( $txt =~ /\$config\['([^']+)'\]\s*=\s*(?:['"]([^'"]*)['"]|(\d+))\s*;/g ) {
        $conf{$1} = defined $2 ? $2 : $3;
    }
    return \%conf;
}

1;
