package hopper

import (
	"archive/zip"
	"bufio"
	"compress/flate"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/pbkdf2"
	"crypto/sha1" //nolint:gosec // the WinZip AES format specifies SHA-1
	"encoding/binary"
	"errors"
	"fmt"
	"hash"
	"hash/crc32"
	"io"
)

// zipEncrypted is the general-purpose flag of an encrypted zip entry, which
// archive/zip ignores: it returns the ciphertext as if it were the content.
const zipEncrypted = 0x1

// zipMethodAES marks a WinZip AES entry, whose real method is in extra field
// zipExtraAES.
const (
	zipMethodAES = 99
	zipExtraAES  = 0x9901
)

var errZipPassword = errors.New("wrong zip password")

// decryptZipMember writes the content of the encrypted entry f to out. It
// returns an error for a wrong password, which can surface only once the whole
// entry has been decoded, so out must not be trusted until it returns nil.
func decryptZipMember(f *zip.File, pw string, out io.Writer) error {
	raw, err := f.OpenRaw()
	if err != nil {
		return fmt.Errorf("zip entry open: %w", err)
	}
	size := int64(f.CompressedSize64) //nolint:gosec // OpenRaw rejects sizes past the archive
	method := f.Method
	var plain io.Reader
	var aesReader *zipAESReader
	if method == zipMethodAES {
		aesReader, method, err = newZipAESReader(raw, size, f.Extra, pw)
		plain = aesReader
	} else {
		plain, err = newZipCryptoReader(raw, f, pw)
	}
	if err != nil {
		return err
	}

	content := plain
	switch method {
	case zip.Store:
	case zip.Deflate:
		fr := flate.NewReader(plain)
		defer fr.Close() //nolint:errcheck // read-only stream
		content = fr
	default:
		return fmt.Errorf("%w: encrypted zip method %d", ErrUnsupportedArchive, method)
	}

	want := int64(f.UncompressedSize64) //nolint:gosec // the caller bounds it
	sum := crc32.NewIEEE()
	n, err := io.Copy(io.MultiWriter(out, sum), io.LimitReader(content, want+1))
	if err != nil {
		return fmt.Errorf("zip entry: %w", err)
	}
	if n != want {
		return fmt.Errorf("zip entry: %w", zip.ErrChecksum)
	}
	// AE-2 entries carry no CRC, only the authentication code.
	if aesReader != nil {
		return aesReader.verify()
	}
	if sum.Sum32() != f.CRC32 {
		return fmt.Errorf("zip entry: %w", zip.ErrChecksum)
	}
	return nil
}

// zipCryptoReader undoes the traditional PKWARE cipher (APPNOTE 6.1).
type zipCryptoReader struct {
	r    io.Reader
	keys [3]uint32
}

func newZipCryptoReader(r io.Reader, f *zip.File, pw string) (*zipCryptoReader, error) {
	z := &zipCryptoReader{r: r, keys: [3]uint32{0x12345678, 0x23456789, 0x34567890}}
	for _, b := range []byte(pw) {
		z.update(b)
	}
	var header [12]byte
	if _, err := io.ReadFull(z, header[:]); err != nil {
		return nil, fmt.Errorf("zip encryption header: %w", err)
	}
	// The last byte repeats one of the CRC, or of the time for an entry written
	// before its CRC was known. It rejects most wrong passwords immediately.
	check := byte(f.CRC32 >> 24)
	if f.Flags&0x8 != 0 {
		check = byte(f.ModifiedTime >> 8)
	}
	if header[11] != check {
		return nil, errZipPassword
	}
	return z, nil
}

func (z *zipCryptoReader) update(b byte) {
	z.keys[0] = crc32.IEEETable[byte(z.keys[0]&0xff)^b] ^ z.keys[0]>>8
	z.keys[1] = (z.keys[1]+z.keys[0]&0xff)*134775813 + 1
	z.keys[2] = crc32.IEEETable[byte(z.keys[2]&0xff)^byte(z.keys[1]>>24)] ^ z.keys[2]>>8
}

func (z *zipCryptoReader) Read(p []byte) (int, error) {
	n, err := z.r.Read(p)
	for i := range p[:n] {
		t := z.keys[2]&0xffff | 2
		p[i] ^= byte(t * (t ^ 1) >> 8 & 0xff)
		z.update(p[i])
	}
	return n, err //nolint:wrapcheck // an io.Reader must return io.EOF unwrapped
}

// zipAESReader decrypts a WinZip AES entry: salt, password check, ciphertext
// in CTR mode with a little-endian counter, then a truncated HMAC-SHA1.
type zipAESReader struct {
	r      io.Reader // ciphertext, teed into mac
	tail   io.Reader // the authentication code after it
	mac    hash.Hash
	block  cipher.Block
	stream [aes.BlockSize]byte
	used   int
	ctr    uint64
}

func newZipAESReader(r io.Reader, size int64, extra []byte, pw string) (*zipAESReader, uint16, error) {
	strength, method, ok := zipAESParams(extra)
	if !ok {
		return nil, 0, fmt.Errorf("zip AES entry: %w", zip.ErrFormat)
	}
	const checkLen, macLen = 2, 10
	keyLen := 8 + 8*strength // 16, 24 or 32
	saltLen := keyLen / 2
	body := size - int64(saltLen) - checkLen - macLen
	if body < 0 {
		return nil, 0, fmt.Errorf("zip AES entry: %w", zip.ErrFormat)
	}
	head := make([]byte, saltLen+checkLen)
	if _, err := io.ReadFull(r, head); err != nil {
		return nil, 0, fmt.Errorf("zip AES header: %w", err)
	}
	keys, err := pbkdf2.Key(sha1.New, pw, head[:saltLen], 1000, 2*keyLen+checkLen)
	if err != nil {
		return nil, 0, fmt.Errorf("zip AES key: %w", err)
	}
	if !hmac.Equal(keys[2*keyLen:], head[saltLen:]) {
		return nil, 0, errZipPassword
	}
	block, err := aes.NewCipher(keys[:keyLen])
	if err != nil {
		return nil, 0, fmt.Errorf("zip AES key: %w", err)
	}
	mac := hmac.New(sha1.New, keys[keyLen:2*keyLen])
	br := bufio.NewReader(r)
	return &zipAESReader{
		r:     io.TeeReader(io.LimitReader(br, body), mac),
		tail:  io.LimitReader(br, macLen),
		mac:   mac,
		block: block,
		used:  aes.BlockSize,
	}, method, nil
}

// zipAESParams reads the key strength (1 to 3) and real compression method
// from an entry's extra fields.
func zipAESParams(extra []byte) (strength int, method uint16, ok bool) {
	for len(extra) >= 4 {
		id, n := binary.LittleEndian.Uint16(extra), int(binary.LittleEndian.Uint16(extra[2:]))
		extra = extra[4:]
		if n > len(extra) {
			break
		}
		if id == zipExtraAES && n >= 7 && extra[4] >= 1 && extra[4] <= 3 {
			return int(extra[4]), binary.LittleEndian.Uint16(extra[5:]), true
		}
		extra = extra[n:]
	}
	return 0, 0, false
}

func (z *zipAESReader) Read(p []byte) (int, error) {
	n, err := z.r.Read(p)
	for i := range p[:n] {
		if z.used == aes.BlockSize {
			z.ctr++
			var counter [aes.BlockSize]byte
			binary.LittleEndian.PutUint64(counter[:], z.ctr)
			z.block.Encrypt(z.stream[:], counter[:])
			z.used = 0
		}
		p[i] ^= z.stream[z.used]
		z.used++
	}
	return n, err //nolint:wrapcheck // an io.Reader must return io.EOF unwrapped
}

// verify checks the authentication code over the whole ciphertext, including
// any the decompressor left unread.
func (z *zipAESReader) verify() error {
	if _, err := io.Copy(io.Discard, z.r); err != nil {
		return fmt.Errorf("zip AES entry: %w", err)
	}
	code, err := io.ReadAll(z.tail)
	if err != nil {
		return fmt.Errorf("zip AES code: %w", err)
	}
	if !hmac.Equal(code, z.mac.Sum(nil)[:10]) {
		return fmt.Errorf("zip AES entry: %w", zip.ErrChecksum)
	}
	return nil
}
