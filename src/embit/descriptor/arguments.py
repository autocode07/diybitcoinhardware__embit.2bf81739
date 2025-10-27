from binascii import hexlify, unhexlify
from .base import DescriptorBase, read_until
from .errors import ArgumentError
from .. import bip32, ec, compact, hashes


class KeyOrigin:
    def __init__(self, fingerprint: bytes, derivation: list):
        self.fingerprint = fingerprint
        self.derivation = derivation

    @classmethod
    def from_string(cls, s: str):
        arr = s.split("/")
        mfp = unhexlify(arr[0])
        assert len(mfp) == 4
        arr[0] = "m"
        path = "/".join(arr)
        derivation = bip32.parse_path(path)
        return cls(mfp, derivation)

    def __str__(self):
        return bip32.path_to_str(self.derivation, fingerprint=self.fingerprint)


class AllowedDerivation(DescriptorBase):

    def __init__(self, indexes=[[0, 1], None]):
        """Initialize with list of allowed derivation elements"""
        self.indexes = indexes if indexes else []

    @property
    def is_wildcard(self):
        """Check if derivation contains wildcards (None elements)"""
        return None in self.indexes

    def fill(self, idx, branch_index=None):
        """Fill wildcards with specific index, return actual derivation path"""
        result = []
        for element in self.indexes:
            if element is None:
                # Wildcard - fill with provided index
                result.append(idx)
            elif isinstance(element, list):
                # Set of allowed values - use branch_index to select
                if branch_index is not None and branch_index < len(element):
                    result.append(element[branch_index])
                else:
                    result.append(element[0])  # Default to first element
            else:
                # Fixed value
                result.append(element)
        return result

    def branch(self, branch_index):
        """Return a new AllowedDerivation for a specific branch"""
        if branch_index is None:
            return AllowedDerivation(self.indexes)
        
        new_indexes = []
        for element in self.indexes:
            if isinstance(element, list) and branch_index < len(element):
                new_indexes.append(element[branch_index])
            else:
                new_indexes.append(element)
        return AllowedDerivation(new_indexes)

    def check_derivation(self, derivation: list):
        """Check if derivation path matches allowed pattern"""
        if len(derivation) != len(self.indexes):
            return False
        
        for i, (actual, allowed) in enumerate(zip(derivation, self.indexes)):
            if allowed is None:
                # Wildcard - any value allowed
                continue
            elif isinstance(allowed, list):
                # Set - actual must be in the set
                if actual not in allowed:
                    return False
            else:
                # Fixed value - must match exactly
                if actual != allowed:
                    return False
        return True

    @classmethod
    def default(cls):
        """Return default derivation pattern"""
        return cls([[0, 1], None])

    @property
    def branches(self):
        """Return list of possible branches"""
        branches = []
        sets = [elem for elem in self.indexes if isinstance(elem, list)]
        if not sets:
            return None
        
        # Find the maximum number of branches from any set
        max_branches = max(len(s) for s in sets) if sets else 1
        return list(range(max_branches))

    @property
    def has_hardend(self):
        """Check if any elements are hardened (>= 2^31)"""
        for element in self.indexes:
            if element is None:
                continue
            elif isinstance(element, list):
                if any(x >= 2**31 for x in element):
                    return True
            else:
                if element >= 2**31:
                    return True
        return False

    @classmethod
    def from_string(cls, der: str, allow_hardened=False, allow_set=True):
        """Parse derivation string like '/0/*' or '/{0,1}/*'"""
        if not der:
            return cls([])
        
        # Remove leading slash if present
        if der.startswith('/'):
            der = der[1:]
        
        if not der:
            return cls([])
        
        elements = der.split('/')
        indexes = []
        
        for element in elements:
            parsed = cls.parse_element(element, allow_hardened, allow_set)
            indexes.append(parsed)
        
        return cls(indexes)

    @classmethod
    def parse_element(cls, d: str, allow_hardened=False, allow_set=True):
        """Parse a single derivation element"""
        if d == '*':
            return None
        
        if d.startswith('{') and d.endswith('}') and allow_set:
            # Parse set like {0,1}
            inner = d[1:-1]
            values = []
            for val in inner.split(','):
                val = val.strip()
                if val.endswith("'") or val.endswith('h'):
                    if not allow_hardened:
                        raise ArgumentError("Hardened derivation not allowed")
                    num = int(val[:-1]) + 2**31
                else:
                    num = int(val)
                values.append(num)
            return values
        
        # Single value
        if d.endswith("'") or d.endswith('h'):
            if not allow_hardened:
                raise ArgumentError("Hardened derivation not allowed")
            return int(d[:-1]) + 2**31
        else:
            return int(d)

    def __str__(self):
        """Convert back to string representation"""
        if not self.indexes:
            return ""
        
        parts = []
        for element in self.indexes:
            if element is None:
                parts.append('*')
            elif isinstance(element, list):
                if len(element) == 1:
                    elem = element[0]
                    if elem >= 2**31:
                        parts.append(str(elem - 2**31) + "'")
                    else:
                        parts.append(str(elem))
                else:
                    set_parts = []
                    for elem in element:
                        if elem >= 2**31:
                            set_parts.append(str(elem - 2**31) + "'")
                        else:
                            set_parts.append(str(elem))
                    parts.append('{' + ','.join(set_parts) + '}')
            else:
                if element >= 2**31:
                    parts.append(str(element - 2**31) + "'")
                else:
                    parts.append(str(element))
        
        return '/' + '/'.join(parts) if parts else ""


class Key(DescriptorBase):
    def __init__(self, key, origin=None, derivation=None, taproot=False):
        self.origin = origin
        self.key = key
        self.taproot = taproot
        if not hasattr(key, "derive") and derivation:
            raise ArgumentError("Key %s doesn't support derivation" % key)
        self.allowed_derivation = derivation

    def __len__(self):
        return 34 - int(self.taproot) # <33:sec> or <32:xonly>

    @property
    def my_fingerprint(self):
        if self.is_extended:
            return self.key.my_fingerprint
        return None

    @property
    def fingerprint(self):
        if self.origin is not None:
            return self.origin.fingerprint
        else:
            if self.is_extended:
                return self.key.my_fingerprint
        return None

    @property
    def derivation(self):
        return [] if self.origin is None else self.origin.derivation

    @classmethod
    def read_from(cls, s, taproot:bool = False):
        """
        Reads key argument from stream.
        If taproot is set to True - allows both x-only and sec pubkeys.
        If taproot is False - will raise when finds xonly pubkey.
        """
        first = s.read(1)
        origin = None
        if first == b"[":
            prefix, char = read_until(s, b"]")
            if char != b"]":
                raise ArgumentError("Invalid key - missing ]")
            origin = KeyOrigin.from_string(prefix.decode())
        else:
            s.seek(-1, 1)
        k, char = read_until(s, b",)/")
        der = b""
        # there is a following derivation
        if char == b"/":
            der, char = read_until(s, b"{,)")
            # we get a set of possible branches: {a,b,c...}
            if char == b"{":
                der += b"{"
                branch, char = read_until(s, b"}")
                if char is None:
                    raise ArgumentError("Failed reading the key, missing }")
                der += branch + b"}"
                rest, char = read_until(s, b",)")
                der += rest
        if char is not None:
            s.seek(-1, 1)
        # parse key
        k = cls.parse_key(k, taproot)
        # parse derivation
        allow_hardened = isinstance(k, bip32.HDKey) and isinstance(k.key, ec.PrivateKey)
        derivation = AllowedDerivation.from_string(
            der.decode(), allow_hardened=allow_hardened
        )
        return cls(k, origin, derivation, taproot)

    @classmethod
    def parse_key(cls, k: bytes, taproot:bool = False):
        # convert to string
        k = k.decode()
        if len(k) in [66, 130] and k[:2] in ["02", "03", "04"]:
            # bare public key
            return ec.PublicKey.parse(unhexlify(k))
        elif taproot and len(k) == 64:
            # x-only pubkey
            return ec.PublicKey.parse(b"\x02"+unhexlify(k))
        elif k[1:4] in ["pub", "prv"]:
            # bip32 key
            return bip32.HDKey.from_base58(k)
        else:
            return ec.PrivateKey.from_wif(k)

    @property
    def is_extended(self):
        return isinstance(self.key, bip32.HDKey)

    def check_derivation(self, derivation_path):
        rest = None
        # full derivation path
        if self.fingerprint == derivation_path.fingerprint:
            origin = self.derivation
            if origin == derivation_path.derivation[: len(origin)]:
                rest = derivation_path.derivation[len(origin) :]
        # short derivation path
        if self.my_fingerprint == derivation_path.fingerprint:
            rest = derivation_path.derivation
        if self.allowed_derivation is None or rest is None:
            return None
        return self.allowed_derivation.check_derivation(rest)

    def get_public_key(self):
        return self.key.get_public_key() if (self.is_extended or self.is_private) else self.key

    def sec(self):
        return self.key.sec()

    def xonly(self):
        return self.key.xonly()

    def taproot_tweak(self, h=b""):
        assert self.taproot
        return self.key.taproot_tweak(h)

    def serialize(self):
        if self.taproot:
            return self.sec()[1:33]
        return self.sec()

    def compile(self):
        d = self.serialize()
        return compact.to_bytes(len(d)) + d

    @property
    def prefix(self):
        if self.origin:
            return "[%s]" % self.origin
        return ""

    @property
    def suffix(self):
        return "" if self.allowed_derivation is None else str(self.allowed_derivation)

    @property
    def can_derive(self):
        return self.allowed_derivation is not None and hasattr(self.key, "derive")

    @property
    def branches(self):
        return self.allowed_derivation.branches if self.allowed_derivation else None

    @property
    def num_branches(self):
        return 1 if self.branches is None else len(self.branches)

    def branch(self, branch_index=None):
        der = self.allowed_derivation.branch(branch_index)
        return type(self)(self.key, self.origin, der, self.taproot)

    @property
    def is_wildcard(self):
        return self.allowed_derivation.is_wildcard if self.allowed_derivation else False

    def derive(self, idx, branch_index=None):
        # nothing to derive
        if self.allowed_derivation is None:
            return self
        der = self.allowed_derivation.fill(idx, branch_index=branch_index)
        k = self.key.derive(der)
        if self.origin:
            origin = KeyOrigin(self.origin.fingerprint, self.origin.derivation + der)
        else:
            origin = KeyOrigin(self.key.child(0).fingerprint, der)
        # empty derivation
        derivation = None
        return type(self)(k, origin, derivation, self.taproot)

    @property
    def is_private(self):
        return isinstance(self.key, ec.PrivateKey) or (
            self.is_extended and self.key.is_private
        )

    def to_public(self):
        if not self.is_private:
            return self
        if isinstance(self.key, ec.PrivateKey):
            return type(self)(self.key.get_public_key(), self.origin, self.allowed_derivation, self.taproot)
        else:
            return type(self)(self.key.to_public(), self.origin, self.allowed_derivation, self.taproot)

    @property
    def private_key(self):
        if not self.is_private:
            raise ArgumentError("Key is not private")
        # either HDKey.key or just the key
        return self.key.key if self.is_extended else self.key

    @property
    def secret(self):
        return self.private_key.secret

    def to_string(self, version=None):
        if isinstance(self.key, ec.PublicKey):
            return self.prefix + hexlify(self.key.sec()).decode()
        if isinstance(self.key, bip32.HDKey):
            return self.prefix + self.key.to_base58(version) + self.suffix
        if isinstance(self.key, ec.PrivateKey):
            return self.prefix + self.key.wif()
        return self.prefix + self.key

    @classmethod
    def from_string(cls, s, taproot=False):
        return cls.parse(s.encode(), taproot)


class KeyHash(Key):
    @classmethod
    def parse_key(cls, k: bytes, *args, **kwargs):
        # convert to string
        kd = k.decode()
        # raw 20-byte hash
        if len(kd) == 40:
            return kd
        return super().parse_key(k, *args, **kwargs)

    def serialize(self, *args, **kwargs):
        if isinstance(self.key, str):
            return unhexlify(self.key)
        # TODO: should it be xonly?
        if self.taproot:
            return hashes.hash160(self.key.sec()[1:33])
        return hashes.hash160(self.key.sec())

    def __len__(self):
        return 21 # <20:pkh>

    def compile(self):
        d = self.serialize()
        return compact.to_bytes(len(d)) + d


class Number(DescriptorBase):
    def __init__(self, num):
        self.num = num

    @classmethod
    def read_from(cls, s):
        num = 0
        char = s.read(1)
        while char in b"0123456789":
            num = 10 * num + int(char.decode())
            char = s.read(1)
        s.seek(-1, 1)
        return cls(num)

    def compile(self):
        if self.num == 0:
            return b"\x00"
        if self.num <= 16:
            return bytes([80 + self.num])
        b = self.num.to_bytes(32, "little").rstrip(b"\x00")
        if b[-1] >= 128:
            b += b"\x00"
        return bytes([len(b)]) + b

    def __len__(self):
        return len(self.compile())

    def __str__(self):
        return "%d" % self.num


class Raw(DescriptorBase):
    def __init__(self, raw):
        if len(raw) != self.LEN * 2:
            raise ArgumentError("Invalid raw element length: %d" % len(raw))
        self.raw = unhexlify(raw)

    @classmethod
    def read_from(cls, s):
        return cls(s.read(2 * cls.LEN).decode())

    def __str__(self):
        return hexlify(self.raw).decode()

    def compile(self):
        return compact.to_bytes(len(self.raw)) + self.raw

    def __len__(self):
        return len(compact.to_bytes(self.LEN)) + self.LEN

class Raw32(Raw):
    LEN = 32
    def __len__(self):
        return 33

class Raw20(Raw):
    LEN = 20
    def __len__(self):
        return 21
