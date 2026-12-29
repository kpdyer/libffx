"""Input validation: keys, alphabets, domains, tweaks."""

import pytest

from ffx import FF1, AlphabetError, DomainError, FFXError, KeyLengthError

KEY = bytes(range(16))


class TestKeys:
    @pytest.mark.parametrize("length", [0, 1, 15, 17, 23, 25, 31, 33, 48])
    def test_bad_key_lengths(self, length):
        with pytest.raises(KeyLengthError):
            FF1(bytes(length), radix=10)

    @pytest.mark.parametrize("length", [16, 24, 32])
    def test_good_key_lengths(self, length):
        FF1(bytes(length), radix=10)

    def test_key_must_be_bytes(self):
        with pytest.raises(TypeError):
            FF1("0" * 16, radix=10)

    def test_bytearray_key_is_copied(self):
        key = bytearray(KEY)
        cipher = FF1(key, radix=10)
        key.clear()
        assert cipher.encrypt("123456") == FF1(KEY, radix=10).encrypt("123456")


class TestAlphabetConfig:
    def test_radix_and_alphabet_together(self):
        with pytest.raises(AlphabetError):
            FF1(KEY, radix=10, alphabet="0123456789")

    @pytest.mark.parametrize("radix", [-1, 0, 1, 37, 100])
    def test_radix_out_of_range(self, radix):
        with pytest.raises(AlphabetError):
            FF1(KEY, radix=radix)

    def test_oversized_radix(self):
        with pytest.raises(AlphabetError):
            FF1(KEY, radix=10**5000)

    @pytest.mark.parametrize("alphabet", ["", "a", "aa", "abca"])
    def test_bad_alphabets(self, alphabet):
        with pytest.raises(AlphabetError):
            FF1(KEY, alphabet=alphabet)

    def test_alphabet_too_large(self):
        with pytest.raises(AlphabetError):
            FF1(KEY, alphabet="".join(map(chr, range(65537))))

    def test_alphabet_at_limit(self):
        FF1(KEY, alphabet="".join(map(chr, range(65536))))

    def test_alphabet_does_not_require_hashable_string(self):
        class Alphabet(str):
            __hash__ = None

        cipher = FF1(KEY, alphabet=Alphabet("0123456789ABCDEF"))
        encrypted = cipher.encrypt("AB12CD")
        assert encrypted == encrypted.upper()
        assert cipher.decrypt(encrypted) == "AB12CD"

    def test_integer_only_instance_rejects_strings(self):
        cipher = FF1(KEY)
        with pytest.raises(AlphabetError, match="radix= or alphabet="):
            cipher.encrypt("0123456789")
        with pytest.raises(AlphabetError, match="radix= or alphabet="):
            cipher.decrypt("0123456789")

    def test_message_outside_alphabet(self):
        cipher = FF1(KEY, radix=10)
        with pytest.raises(AlphabetError):
            cipher.encrypt("01234x6789")
        with pytest.raises(AlphabetError):
            cipher.decrypt("01234x6789")

    @pytest.mark.parametrize("message", ["ABCDEF", "1_2345", "+12345", "１２３４５６", " 12345"])
    def test_only_exact_alphabet_characters(self, message):
        # int(message, 16) would accept these.
        cipher = FF1(KEY, radix=16)
        with pytest.raises(AlphabetError):
            cipher.encrypt(message)

    @pytest.mark.parametrize(
        "message",
        ["ABCDEF", "aBcDeF", "1_2345", "+12345", "-12345", " 12345", "12345 ", "１２３４５６"],
    )
    def test_radix36_only_exact_alphabet_characters(self, message):
        # int(message, 36) would accept these.
        cipher = FF1(KEY, radix=36)
        with pytest.raises(AlphabetError):
            cipher.encrypt(message)
        with pytest.raises(AlphabetError):
            cipher.decrypt(message)

    @pytest.mark.parametrize("radix", [2, 4, 8, 10, 16, 32, 36])
    def test_numerals_to_int_empty_string_is_zero(self, radix):
        cipher = FF1(KEY, radix=radix)
        assert cipher._numerals is not None
        assert cipher._numerals.to_int("") == 0

    def test_numerals_custom_alphabet_to_int_empty_string_is_zero(self):
        cipher = FF1(KEY, alphabet="ACGT")
        assert cipher._numerals is not None
        assert cipher._numerals.to_int("") == 0

    def test_message_must_be_str(self):
        cipher = FF1(KEY, radix=10)
        with pytest.raises(TypeError):
            cipher.encrypt(123456789)


class TestMaximumSize:
    def test_string_at_limit(self):
        cipher = FF1(KEY, radix=2)
        message = "01" * (8192 // 2)
        assert cipher.decrypt(cipher.encrypt(message)) == message

    @pytest.mark.parametrize("radix", [2, 10, 36])
    def test_string_over_limit(self, radix):
        cipher = FF1(KEY, radix=radix)
        with pytest.raises(DomainError, match="maximum"):
            cipher.encrypt("0" * 8193)

    def test_integer_at_limit(self):
        cipher = FF1(KEY)
        domain = 2**8192
        y = cipher.encrypt_int(0, domain=domain)
        assert cipher.decrypt_int(y, domain=domain) == 0

    def test_integer_over_limit(self):
        cipher = FF1(KEY)
        with pytest.raises(DomainError, match="maximum"):
            cipher.encrypt_int(0, domain=2**8192 + 1)


class TestDomainGating:
    def test_below_default_floor(self):
        cipher = FF1(KEY, radix=10)
        with pytest.raises(DomainError):
            cipher.encrypt("12345")  # 10**5 < 1_000_000
        assert len(cipher.encrypt("123456")) == 6  # 10**6 is allowed

    def test_small_domain_opt_in(self):
        relaxed = FF1(KEY, radix=10, allow_small_domain=True)
        ciphertext = relaxed.encrypt("42")  # 10**2 == 100, at the floor
        assert relaxed.decrypt(ciphertext) == "42"
        with pytest.raises(DomainError):
            FF1(KEY, radix=2, allow_small_domain=True).encrypt("010101")  # 64 < 100

    def test_minimum_two_numerals(self):
        relaxed = FF1(KEY, alphabet="".join(map(chr, range(256))), allow_small_domain=True)
        with pytest.raises(DomainError):
            relaxed.encrypt("\x01")  # domain 256 is fine, but n == 1


class TestTweaks:
    @pytest.mark.parametrize("tweak", ["text", 0, 1.5, [1, 2], None])
    def test_tweak_type_errors(self, tweak):
        cipher = FF1(KEY, radix=10)
        with pytest.raises(TypeError):
            cipher.encrypt("123456", tweak=tweak)
        with pytest.raises(TypeError):
            cipher.decrypt("123456", tweak=tweak)
        with pytest.raises(TypeError):
            cipher.encrypt_int(0, domain=10**6, tweak=tweak)

    def test_bytearray_tweak_accepted(self):
        cipher = FF1(KEY, radix=10)
        assert cipher.encrypt("123456", tweak=bytearray(b"tw")) == cipher.encrypt(
            "123456", tweak=b"tw"
        )

    def test_tweak_too_long_is_domain_error(self):
        class Huge(bytes):
            def __len__(self):
                return 2**32

        cipher = FF1(KEY, radix=10)
        with pytest.raises(DomainError):
            cipher.encrypt("123456", tweak=Huge())
        with pytest.raises(DomainError):
            cipher.encrypt_int(0, domain=10**6, tweak=Huge())


class TestArgumentTypes:
    """Wrong argument *types* raise TypeError, never an FFXError."""

    @pytest.mark.parametrize("radix", ["10", 10.0, True, [10]])
    def test_radix_must_be_int(self, radix):
        with pytest.raises(TypeError):
            FF1(KEY, radix=radix)

    @pytest.mark.parametrize("alphabet", [b"0123456789", 36, ["a", "b"]])
    def test_alphabet_must_be_str(self, alphabet):
        with pytest.raises(TypeError):
            FF1(KEY, alphabet=alphabet)

    @pytest.mark.parametrize("flag", ["False", 1, 0, None])
    def test_allow_small_domain_must_be_bool(self, flag):
        with pytest.raises(TypeError, match="allow_small_domain"):
            FF1(KEY, allow_small_domain=flag)


class TestErrorHierarchy:
    def test_validation_errors_are_ffxerror_and_valueerror(self):
        for exc in (KeyLengthError, AlphabetError, DomainError):
            assert issubclass(exc, FFXError)
            assert issubclass(exc, ValueError)
