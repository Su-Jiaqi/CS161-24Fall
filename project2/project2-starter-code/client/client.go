package client

// package main

// CS 161 Project 2

// You MUST NOT change the`se default imports. ANY additional imports
// may break the autograder!

import (
	"bytes"
	"encoding/json"

	userlib "github.com/cs161-staff/project2-userlib"
	"github.com/google/uuid"

	// hex.EncodeToString(...) is useful for converting []byte to string

	// Useful for string manipulation
	"strings"

	// Useful for formatting strings (e.g. `fmt.Sprintf`).
	"fmt"

	// Useful for creating new error messages to return using errors.New("...")
	"errors"

	// Optional.
	_ "strconv"
)

// This is the type definition for the User struct.
// A Go struct is like a Python or Java class - it can have attributes
// (e.g. like the Username attribute) and methods (e.g. like the StoreFile method below).
type User struct {
	Username    string
	SignKey     userlib.DSSignKey
	UserDecKey1 userlib.PKEDecKey
	UserDecKey2 userlib.PKEDecKey
	// You can add other attributes here if you want! But note that in order for attributes to
	// be included when this struct is serialized to/from JSON, they must be capitalized.
	// On the flipside, if you have an attribute that you want to be able to access from
	// this struct's methods, but you DON'T want that value to be included in the serialized value
	// of this struct that's stored in datastore, then you can use a "private" variable (e.g. one that
	// begins with a lowercase letter).
}

type FileContent struct {
	EncBlock []byte
	NxtBlock *FileContent
}

type File struct {
	Creator           string
	FileLength        int
	FileHead          userlib.UUID
	FileTail          userlib.UUID
	FileContentEncKey []byte
	FileContentMacKey []byte
	AccessListUUID    userlib.UUID
}
type InviteLink struct {
	FileUUID   userlib.UUID
	FileEncKey []byte
	FileMacKey []byte
	UUIDSrc    []byte
}
type Edge struct {
	Sender   string
	Receiver string
	Filename string
}
type AccessList struct {
	Username string
	Filename string
	Edge     []Edge
}

// NOTE: The following methods have toy (insecure!) implementations.
// Initializes a new user by generating keys, storing user data, and validating the username.
func InitUser(username, password string) (*User, error) {
	// Validate that the username is not empty
	if err := validateUsername(username); err != nil {
		return nil, err
	}

	// Generate the encryption and signing keys for the user
	userEncKey1, userDecKey1, userEncKey2, userDecKey2, userSignKey, userVerifyKey := generateUserKeys()

	// Check if the username already exists in the keystore
	if err := checkUsernameExists(username); err != nil {
		return nil, err
	}

	// Store the generated keys in the keystore for future reference
	storeKeys(username, userEncKey1, userEncKey2, userVerifyKey)

	// Initialize a new User struct with the generated keys and username
	user := &User{
		Username:    username,
		SignKey:     userSignKey,
		UserDecKey1: userDecKey1,
		UserDecKey2: userDecKey2,
	}

	// Store user data securely in the datastore
	if err := storeUserData(user, username, password); err != nil {
		return nil, err
	}
	return user, nil
}

// Validate if the username is empty.
func validateUsername(username string) error {
	if username == "" {
		return errors.New(strings.ToTitle("Empty username"))
	}
	return nil
}

// Generate encryption and signing keys for the user.
func generateUserKeys() (userlib.PKEEncKey, userlib.PKEDecKey, userlib.PKEEncKey, userlib.PKEDecKey, userlib.DSSignKey, userlib.DSVerifyKey) {
	// Generate the first set of public and private encryption keys
	userEncKey1, userDecKey1, _ := userlib.PKEKeyGen()

	// Generate the second set of public and private encryption keys
	userEncKey2, userDecKey2, _ := userlib.PKEKeyGen()

	// Generate signing and verification keys for digital signatures
	userSignKey, userVerifyKey, _ := userlib.DSKeyGen()
	return userEncKey1, userDecKey1, userEncKey2, userDecKey2, userSignKey, userVerifyKey
}

// Check if the username already exists in the keystore.
func checkUsernameExists(username string) error {
	// Check if there is already a key in the keystore for this username
	if _, ok := userlib.KeystoreGet(username + "1"); ok {
		return errors.New(strings.ToTitle("Username Exist"))
	}
	return nil
}

// Store the user's public encryption and verification keys in the keystore.
func storeKeys(username string, encKey1, encKey2 userlib.PKEEncKey, verifyKey userlib.DSVerifyKey) {
	// Store the first public encryption key with a suffix "1" for identification
	userlib.KeystoreSet(username+"1", encKey1)

	// Store the second public encryption key with a suffix "2" for identification
	userlib.KeystoreSet(username+"2", encKey2)

	// Store the digital signature verification key with a suffix "3" for identification
	userlib.KeystoreSet(username+"3", verifyKey)
}

// Store the serialized user data in the datastore with encryption and a Message Authentication Code (MAC).
func storeUserData(user *User, username, password string) error {
	// Serialize the user struct to JSON format
	userByte, err := json.Marshal(user)
	if err != nil {
		return err
	}

	// Derive an encryption key from the password and username using Argon2 key derivation
	userEncSK := userlib.Argon2Key([]byte(password), []byte(username), 16)

	// Encrypt the serialized user data with the derived key and a random initialization vector
	userEnc := userlib.SymEnc(userEncSK, userlib.RandomBytes(16), userByte)

	// Generate a MAC key for integrity verification
	userMacKey, err := generateUserMacKey(userEncSK)
	if err != nil {
		return err
	}

	// Generate a unique UUID for the user based on their username
	userUUID, err := generateUserUUID(username)
	if err != nil {
		return err
	}

	// Calculate the MAC for the encrypted user data to ensure integrity
	userMac, err := userlib.HMACEval(userMacKey[:16], userEnc)
	if err != nil {
		return err
	}

	// Store the combined MAC and encrypted user data in the datastore
	userlib.DatastoreSet(userUUID, ConcatenateBytes(userMac, userEnc))
	return nil
}

// Generate a MAC key from the encryption key for data integrity verification.
func generateUserMacKey(userEncSK []byte) ([]byte, error) {
	// Derives a MAC key using KDF (Key Derivation Function) from the encryption key
	return userlib.HashKDF(userEncSK, []byte("regenerate"))
}

// Generate a UUID for the user derived from the username for unique identification.
func generateUserUUID(username string) (userlib.UUID, error) {
	// Derives a 16-byte key from the username using Argon2 for UUID generation
	usernameByte := userlib.Argon2Key([]byte(username), []byte(""), 16)
	return uuid.FromBytes(usernameByte)
}

// Retrieve and authenticate user data from the datastore.
func GetUser(username, password string) (*User, error) {
	// Generate UUID and keys for the user based on username and password
	usernameHash := userlib.Argon2Key([]byte(username), []byte(""), 16)
	userUUID, err := uuid.FromBytes(usernameHash)
	if err != nil {
		return nil, fmt.Errorf("failed to generate UUID: %w", err)
	}

	// Derive the encryption and MAC keys from the password and username
	userEncKey := userlib.Argon2Key([]byte(password), []byte(username), 16)
	userMacKey, err := userlib.HashKDF(userEncKey, []byte("regenerate"))
	if err != nil {
		return nil, fmt.Errorf("failed to generate MAC key: %w", err)
	}

	// Retrieve stored user data from datastore using the generated UUID
	data, exists := userlib.DatastoreGet(userUUID)
	if !exists {
		return nil, errors.New(strings.ToTitle("User not found"))
	}

	// Verify MAC to ensure the data has not been tampered with
	macStored, encryptedData := data[:64], data[64:]
	calculatedMac, err := userlib.HMACEval(userMacKey[:16], encryptedData)
	if err != nil {
		return nil, fmt.Errorf("failed to calculate MAC: %w", err)
	}
	if !userlib.HMACEqual(calculatedMac, macStored) {
		return nil, errors.New(strings.ToTitle("Wrong password"))
	}

	// Decrypt user data and unmarshal it into the User struct
	decryptedData := userlib.SymDec(userEncKey, encryptedData)
	var user User
	if err := json.Unmarshal(decryptedData, &user); err != nil {
		return nil, fmt.Errorf("failed to unmarshal user data: %w", err)
	}

	return &user, nil
}

// MarshObject encrypts file data and stores it in the datastore with a MAC for integrity.
func MarshObject(FileUUID userlib.UUID, FileToByte, FileEncKey, FileMacKey []byte) error {
	// Encrypt the file content with the given encryption key and a random initialization vector
	encryptedContent := userlib.SymEnc(FileEncKey, userlib.RandomBytes(16), FileToByte)

	// Compute the MAC for the encrypted content to verify data integrity
	contentMAC, err := userlib.HMACEval(FileMacKey, encryptedContent)
	if err != nil {
		return fmt.Errorf("failed to compute MAC: %w", err)
	}

	// Store the combined MAC and encrypted content in the datastore under the specified UUID
	userlib.DatastoreSet(FileUUID, ConcatenateBytes(contentMAC, encryptedContent))
	return nil
}

// LongPKEEnc encrypts the input text in chunks using public key encryption and concatenates the results.
func LongPKEEnc(key userlib.PKEEncKey, text []byte) ([]byte, error) {
	var encryptedData []byte
	const chunkSize = 64

	// Encrypt the text in chunks of the defined size
	for i := 0; i < len(text); i += chunkSize {
		end := i + chunkSize
		if end > len(text) {
			end = len(text)
		}

		// Encrypt each chunk and append the result to the final encrypted data
		encryptedChunk, err := userlib.PKEEnc(key, text[i:end])
		if err != nil {
			return nil, fmt.Errorf("encryption failed for chunk %d: %w", i/chunkSize, err)
		}
		encryptedData = ConcatenateBytes(encryptedData, encryptedChunk)
	}

	// Return the concatenated encrypted data
	return encryptedData, nil
}

// LongPKEDec decrypts the input data in chunks using public key decryption and concatenates the results.
func LongPKEDec(key userlib.PKEDecKey, text []byte) ([]byte, error) {
	var decryptedData []byte
	const chunkSize = 256

	// Decrypt the text in chunks of the defined size
	for i := 0; i < len(text); i += chunkSize {
		end := i + chunkSize
		if end > len(text) {
			end = len(text)
		}

		// Decrypt each chunk and append the result to the final decrypted data
		decryptedChunk, err := userlib.PKEDec(key, text[i:end])
		if err != nil {
			return nil, fmt.Errorf("decryption failed for chunk %d: %w", i/chunkSize, err)
		}
		decryptedData = ConcatenateBytes(decryptedData, decryptedChunk)
	}

	// Return the concatenated decrypted data
	return decryptedData, nil
}

// StoreFile either creates a new file or updates an existing one with the specified content.
func (userdata *User) StoreFile(filename string, content []byte) error {
	// Generate a unique storage key for the file using the filename and username
	storageKey, _ := uuid.FromBytes(userlib.Hash([]byte(filename + "-" + userdata.Username))[:16])

	// Check if a file with this storage key already exists
	if _, exists := userlib.DatastoreGet(storageKey); !exists {
		// If not, generate encryption and MAC keys for the new file content
		fileEncKey := userlib.RandomBytes(16)
		fileMacKey := userlib.RandomBytes(16)

		// Generate a unique UUID for the file itself and ensure it is unique in the datastore
		var fileUUID userlib.UUID
		for {
			uuidSrc := userlib.RandomBytes(16)
			tempUUID, err := uuid.FromBytes(uuidSrc)
			if err != nil {
				return err
			}
			if _, exists := userlib.DatastoreGet(tempUUID); !exists {
				fileUUID = tempUUID
				break
			}
		}

		// Retrieve the user's second encryption key from the keystore
		userEncKey, found := userlib.KeystoreGet(userdata.Username + "2")
		if !found {
			return errors.New(strings.ToTitle("User info not found"))
		}

		// Encrypt file's encryption keys and UUID for secure storage
		fileUUIDEnc, err := userlib.PKEEnc(userEncKey, ConcatenateBytes(fileEncKey, fileMacKey, fileUUID[:]))
		if err != nil {
			return err
		}

		// Generate a MAC for the encrypted file UUID
		srcKey, err := userlib.HashKDF([]byte(strings.Repeat(userdata.Username+"-", 16))[:16], []byte("Mac FileUUID"))
		if err != nil {
			return err
		}
		fileUUIDMac, err := userlib.HMACEval(srcKey[:16], fileUUIDEnc)
		if err != nil {
			return err
		}

		// Store the combined MAC and encrypted UUID in the datastore
		userlib.DatastoreSet(storageKey, ConcatenateBytes(fileUUIDMac, fileUUIDEnc))

		// Derive encryption and MAC keys for actual file content
		contentEncKey, err := userlib.HashKDF(fileEncKey, []byte("encrypt file content"))
		if err != nil {
			return err
		}
		contentMacKey, err := userlib.HashKDF(fileMacKey, []byte("mac file content"))
		if err != nil {
			return err
		}

		// Encrypt and store the file content in blocks, retrieving head/tail pointers
		fileHead, fileTail, err := EncryptAndStoreFile(content, contentEncKey[:16], contentMacKey[:16])
		if err != nil {
			return err
		}

		// Initialize and store an access list for the file
		accessListUUID := uuid.New()
		accessList := AccessList{Username: userdata.Username, Filename: filename, Edge: []Edge{}}
		accessListData, err := json.Marshal(accessList)
		if err != nil {
			return err
		}

		// Encrypt and store the access list securely in the datastore
		accessListEnc := userlib.SymEnc(contentEncKey[:16], userlib.RandomBytes(16), accessListData)
		accessListMac, err := userlib.HMACEval(contentMacKey[:16], accessListEnc)
		if err != nil {
			return err
		}
		userlib.DatastoreSet(accessListUUID, ConcatenateBytes(accessListMac, accessListEnc))

		// Create file metadata and store it securely in the datastore
		fileMetadata := &File{
			Creator:           userdata.Username,
			FileLength:        len(content),
			FileHead:          fileHead,
			FileTail:          fileTail,
			FileContentEncKey: contentEncKey[:16],
			FileContentMacKey: contentMacKey[:16],
			AccessListUUID:    accessListUUID,
		}
		fileData, err := json.Marshal(fileMetadata)
		if err != nil {
			return err
		}
		if err := MarshObject(fileUUID, fileData, fileEncKey, fileMacKey); err != nil {
			return err
		}

	} else {
		// Update the existing file content if it already exists in the datastore
		file, fileUUID, fileEncKey, fileMacKey, _, err := getPointer(filename, userdata)
		if err != nil {
			return err
		}

		// Update the file length and re-encrypt content with current encryption keys
		file.FileLength = len(content)
		file.FileHead, file.FileTail, err = EncryptAndStoreFile(content, file.FileContentEncKey, file.FileContentMacKey)
		if err != nil {
			return err
		}

		// Marshal the updated file metadata and store it back in the datastore
		fileData, err := json.Marshal(&file)
		if err != nil {
			return err
		}
		if err := MarshObject(fileUUID, fileData, fileEncKey, fileMacKey); err != nil {
			return err
		}
	}
	return nil
}

// Append content to an existing file in chunks and update the tail pointer.
func appendOperator(content []byte, encKey []byte, macKey []byte, tail userlib.UUID) (newTail userlib.UUID, err error) {
	if len(content) == 0 {
		// If content is empty, return the current tail pointer as is
		return tail, nil
	}

	const blockSize = 256
	// Retrieve the last block of the file from the datastore to append content
	beginBlock, ok := userlib.DatastoreGet(tail)
	if !ok {
		return newTail, errors.New("failed to retrieve file block")
	}

	// Check if the block length is valid before processing
	if len(beginBlock) < 64 {
		return newTail, errors.New("invalid file block length")
	}

	// Separate the stored MAC, next pointer source, and encrypted content
	contentMacStored, nxtSrc, contentEnc := beginBlock[:64], beginBlock[64:80], beginBlock[80:]
	// Calculate the MAC and verify integrity
	contentMac, err := userlib.HMACEval(macKey, beginBlock[64:])
	if err != nil {
		return newTail, err
	}
	if !userlib.HMACEqual(contentMac, contentMacStored) {
		return uuid.New(), errors.New("file content tampered")
	}

	// Decrypt the last block and combine it with new content to append
	contentDec := userlib.SymDec(encKey, contentEnc)
	content = ConcatenateBytes(contentDec, content)

	now := tail
	// Loop through content in chunks, encrypting and storing each one
	for i := 0; i < len(content); i += blockSize {
		end := i + blockSize
		if end > len(content) {
			end = len(content)
		}
		contentEnc := userlib.SymEnc(encKey, userlib.RandomBytes(16), content[i:end])

		// Generate a unique next pointer (UUID) for the file block
		nxt, err := uuid.FromBytes(nxtSrc)
		if err != nil {
			return uuid.New(), err
		}

		// Ensure the next UUID is unique
		for _, ok := userlib.DatastoreGet(nxt); ok; _, ok = userlib.DatastoreGet(nxt) {
			nxtSrc = userlib.RandomBytes(16)
			nxt, err = uuid.FromBytes(nxtSrc)
			if err != nil {
				return uuid.New(), err
			}
		}

		// Calculate MAC for integrity and store the block in the datastore
		contentMac, err := userlib.HMACEval(macKey, ConcatenateBytes(nxtSrc, contentEnc))
		if err != nil {
			return uuid.New(), err
		}
		userlib.DatastoreSet(now, ConcatenateBytes(contentMac, nxtSrc, contentEnc))

		// Update the new tail pointer at the end of the content
		if end == len(content) {
			newTail = now
		}
		now = nxt
	}
	return newTail, nil
}

// Retrieve metadata and keys for a file based on the filename and user credentials.
func getPointer(filename string, userdata *User) (file File, UUID userlib.UUID, key1, key2, src []byte, err error) {
	// Generate a unique storage key using the filename and username
	storageKey, _ := uuid.FromBytes(userlib.Hash([]byte(filename + "-" + userdata.Username))[:16])

	// Retrieve the file's unique UUID data from the datastore
	fileUUIDData, exists := userlib.DatastoreGet(storageKey)
	if !exists {
		return file, uuid.New(), nil, nil, nil, errors.New(strings.ToTitle("User does not have this file"))
	}

	// Derive a MAC key from the username for file UUID integrity verification
	usernameKey := strings.Repeat(userdata.Username+"-", 16)
	srcKey, err := userlib.HashKDF([]byte(usernameKey[:16]), []byte("Mac FileUUID"))
	if err != nil {
		return file, uuid.New(), nil, nil, nil, err
	}

	// Verify MAC to confirm the UUID data has not been tampered
	macStored, encryptedUUID := fileUUIDData[:64], fileUUIDData[64:]
	calculatedMac, err := userlib.HMACEval(srcKey[:16], encryptedUUID)
	if err != nil {
		return file, uuid.New(), nil, nil, nil, err
	}
	if !userlib.HMACEqual(calculatedMac, macStored) {
		return file, uuid.New(), nil, nil, nil, errors.New(strings.ToTitle("FileUUID is tampered"))
	}

	// Decrypt the UUID data to retrieve the file's encryption and MAC keys
	decryptedUUIDData, err := userlib.PKEDec(userdata.UserDecKey2, encryptedUUID)
	if err != nil {
		return file, uuid.New(), nil, nil, nil, err
	}
	fileEncKey, fileMacKey, uuidSource := decryptedUUIDData[:16], decryptedUUIDData[16:32], decryptedUUIDData[32:]
	fileUUID, _ := uuid.FromBytes(uuidSource)

	// Retrieve the file's metadata from the datastore
	fileData, exists := userlib.DatastoreGet(fileUUID)
	if !exists {
		return file, uuid.New(), nil, nil, nil, errors.New(strings.ToTitle("Didn't get file information/ You don't have access to this file"))
	}

	// Verify the MAC of the file metadata to ensure integrity
	fileDataMacStored, fileDataEncrypted := fileData[:64], fileData[64:]
	fileDataMacCalculated, err := userlib.HMACEval(fileMacKey, fileDataEncrypted)
	if err != nil {
		return file, uuid.New(), nil, nil, nil, err
	}
	if !userlib.HMACEqual(fileDataMacCalculated, fileDataMacStored) {
		return file, uuid.New(), nil, nil, nil, errors.New(strings.ToTitle("File information is tampered"))
	}

	// Decrypt the metadata and deserialize it into the File struct
	fileDecryptedData := userlib.SymDec(fileEncKey, fileDataEncrypted)
	if err := json.Unmarshal(fileDecryptedData, &file); err != nil {
		return file, uuid.New(), nil, nil, nil, err
	}

	// Verify access permissions by retrieving the access list
	if _, err := GetAccessList(file); err != nil {
		return file, uuid.New(), nil, nil, nil, err
	}

	return file, fileUUID, fileEncKey, fileMacKey, uuidSource, nil
}

func (userdata *User) AppendToFile(filename string, content []byte) error {
	// Retrieve the file metadata and keys using getPointer
	file, fileUUID, fileEncKey, fileMacKey, _, err := getPointer(filename, userdata)
	if err != nil {
		return err
	}

	// Append new content to the file and update the tail pointer
	newTail, _ := appendOperator(content, file.FileContentEncKey, file.FileContentMacKey, file.FileTail)
	file.FileTail = newTail
	file.FileLength += len(content)

	// Serialize the updated file metadata
	updatedFileData, err := json.Marshal(file)
	if err != nil {
		return err
	}

	// Store the updated file metadata in the datastore
	if err := MarshObject(fileUUID, updatedFileData, fileEncKey, fileMacKey); err != nil {
		return err
	}

	return nil
}

func (userdata *User) LoadFile(filename string) ([]byte, error) {
	// Retrieve file metadata and encryption keys using getPointer
	file, _, _, _, _, err := getPointer(filename, userdata)
	if err != nil {
		return nil, err
	}

	// Initialize content and set the starting point to the head of the file
	var content []byte
	currentBlock := file.FileHead

	// Iterate through each block in the linked list
	for {
		// Retrieve the current block from the datastore
		blockData, exists := userlib.DatastoreGet(currentBlock)
		if !exists {
			break
		}

		// Extract the MAC, next block UUID source, and encrypted content
		storedMac, nextUUIDSrc, encryptedContent := blockData[:64], blockData[64:80], blockData[80:]

		// Verify the MAC to ensure data integrity
		calculatedMac, err := userlib.HMACEval(file.FileContentMacKey, blockData[64:])
		if err != nil {
			return nil, err
		}
		if !userlib.HMACEqual(calculatedMac, storedMac) {
			return nil, errors.New(strings.ToTitle("File content tampered"))
		}

		// Decrypt the content and append it to the final content array
		decryptedContent := userlib.SymDec(file.FileContentEncKey, encryptedContent)
		content = ConcatenateBytes(content, decryptedContent)

		// Update currentBlock to the UUID of the next block in the list
		currentBlock, err = uuid.FromBytes(nextUUIDSrc)
		if err != nil {
			return nil, err
		}
	}

	return content, nil
}

func (userdata *User) CreateInvitation(filename string, recipientUsername string) (invitationPtr uuid.UUID, err error) {
	// Retrieve file metadata and encryption keys using getPointer
	_, fileUUID, fileEncKey, fileMacKey, src, err := getPointer(filename, userdata)
	if err != nil {
		return invitationPtr, err
	}

	// Create an invitation link with the necessary file data
	inviteLink := &InviteLink{
		FileUUID:   fileUUID,
		FileEncKey: fileEncKey,
		FileMacKey: fileMacKey,
		UUIDSrc:    src,
	}

	// Generate a unique invitation UUID based on filename, sender, and recipient
	inviteLinkUUID, _ := uuid.FromBytes(userlib.Hash([]byte(filename + "-" + userdata.Username + "-" + recipientUsername))[:16])

	// Serialize the invitation link for encryption
	inviteLinkData, _ := json.Marshal(inviteLink)

	// Retrieve the recipient's encryption key from the keystore
	recipientEncKey, _ := userlib.KeystoreGet(recipientUsername + "1")

	// Encrypt the invitation link data with the recipient's public key
	encryptedInviteLink, err := LongPKEEnc(recipientEncKey, inviteLinkData)
	if err != nil {
		return uuid.New(), err
	}

	// Sign the encrypted invitation link to ensure authenticity
	signature, err := userlib.DSSign(userdata.SignKey, encryptedInviteLink)
	if err != nil {
		return uuid.New(), err
	}

	// Store the combined signature and encrypted invitation link in the datastore
	userlib.DatastoreSet(inviteLinkUUID, ConcatenateBytes(signature, encryptedInviteLink))

	return inviteLinkUUID, nil
}

func GetAccessList(file File) (AccessList, error) {
	// Retrieve the encrypted access list from the datastore
	accessListData, exists := userlib.DatastoreGet(file.AccessListUUID)
	if !exists {
		return AccessList{}, errors.New("Access list not found in datastore")
	}

	// Separate the MAC and encrypted content
	storedMac, encryptedAccessList := accessListData[:64], accessListData[64:]

	// Calculate the MAC of the encrypted access list to verify integrity
	calculatedMac, err := userlib.HMACEval(file.FileContentMacKey, encryptedAccessList)
	if err != nil {
		return AccessList{}, err
	}
	if !userlib.HMACEqual(storedMac, calculatedMac) {
		return AccessList{}, errors.New(strings.ToTitle("AccessList is tampered"))
	}

	// Decrypt the access list content
	decryptedAccessList := userlib.SymDec(file.FileContentEncKey, encryptedAccessList)

	// Deserialize the decrypted content into an AccessList struct
	var accessList AccessList
	if err := json.Unmarshal(decryptedAccessList, &accessList); err != nil {
		return AccessList{}, err
	}

	return accessList, nil
}

func (userdata *User) AcceptInvitation(senderUsername string, invitationPtr uuid.UUID, filename string) error {
	// Check if the user already has access to the file
	storageKey, _ := uuid.FromBytes(userlib.Hash([]byte(filename + "-" + userdata.Username))[:16])
	if _, exists := userlib.DatastoreGet(storageKey); exists {
		return errors.New(strings.ToTitle("User has this file"))
	}

	// Retrieve the invitation link from the datastore
	inviteData, exists := userlib.DatastoreGet(invitationPtr)
	if !exists {
		return errors.New(strings.ToTitle("Invitation link is revoked"))
	}

	// Verify the signature of the invitation link
	verifyKey, _ := userlib.KeystoreGet(senderUsername + "3")
	if err := userlib.DSVerify(verifyKey, inviteData[256:], inviteData[:256]); err != nil {
		return err
	}

	// Decrypt the invitation content
	decryptedInviteData, err := LongPKEDec(userdata.UserDecKey1, inviteData[256:])
	if err != nil {
		return err
	}

	// Deserialize the decrypted data into an InviteLink structure
	var inviteLink InviteLink
	if err := json.Unmarshal(decryptedInviteData, &inviteLink); err != nil {
		return err
	}

	// Retrieve the file data using the file UUID from the invitation link
	fileData, exists := userlib.DatastoreGet(inviteLink.FileUUID)
	if !exists {
		return errors.New(strings.ToTitle("File information not found"))
	}

	// Verify the MAC of the file data
	storedFileMac, encryptedFileData := fileData[:64], fileData[64:]
	calculatedFileMac, err := userlib.HMACEval(inviteLink.FileMacKey, encryptedFileData)
	if err != nil {
		return err
	}
	if !userlib.HMACEqual(storedFileMac, calculatedFileMac) {
		return errors.New(strings.ToTitle("File information is tampered"))
	}

	// Decrypt the file metadata and deserialize it
	decryptedFileData := userlib.SymDec(inviteLink.FileEncKey, encryptedFileData)
	var file File
	if err := json.Unmarshal(decryptedFileData, &file); err != nil {
		return err
	}

	// Retrieve and update the file's access list
	accessList, err := GetAccessList(file)
	if err != nil {
		return err
	}
	accessList.Edge = append(accessList.Edge, Edge{
		Sender:   senderUsername,
		Receiver: userdata.Username,
		Filename: filename,
	})
	updatedAccessListData, err := json.Marshal(accessList)
	if err != nil {
		return err
	}
	if err := MarshObject(file.AccessListUUID, updatedAccessListData, file.FileContentEncKey, file.FileContentMacKey); err != nil {
		return err
	}

	// Encrypt and store the file metadata for the user
	userEncKey, exists := userlib.KeystoreGet(userdata.Username + "2")
	if !exists {
		return errors.New(strings.ToTitle("User info not found"))
	}
	encryptedFileUUID, err := userlib.PKEEnc(userEncKey, ConcatenateBytes(inviteLink.FileEncKey, inviteLink.FileMacKey, inviteLink.UUIDSrc))
	if err != nil {
		return err
	}

	// Create a MAC for the encrypted file UUID and store it
	srcKey, err := userlib.HashKDF([]byte(strings.Repeat(userdata.Username+"-", 16))[:16], []byte("Mac FileUUID"))
	if err != nil {
		return err
	}
	fileUUIDMac, err := userlib.HMACEval(srcKey[:16], encryptedFileUUID)
	if err != nil {
		return err
	}
	userlib.DatastoreSet(storageKey, ConcatenateBytes(fileUUIDMac, encryptedFileUUID))

	return nil
}

func DeleteAccess(list *AccessList, recipientUsername string) bool {
	// Initialize a queue for processing the recipient and related users
	queue := []string{}
	initialEdgeCount := len(list.Edge)

	// First pass: find and remove all edges where the recipient is the receiver
	for i := 0; i < len(list.Edge); i++ {
		if list.Edge[i].Receiver == recipientUsername {
			// Add this receiver to the queue
			queue = append(queue, list.Edge[i].Receiver)

			// Delete the corresponding storage entry from the datastore
			storageKey, _ := uuid.FromBytes(userlib.Hash([]byte(list.Edge[i].Filename + "-" + list.Edge[i].Receiver))[:16])
			userlib.DatastoreDelete(storageKey)

			// Remove the edge by slicing
			list.Edge = append(list.Edge[:i], list.Edge[i+1:]...)
			i-- // Adjust index after removal
		}
	}

	// Process the queue to remove edges of users who were shared by the original recipient
	for len(queue) > 0 {
		// Get the next sender to process from the queue
		currentSender := queue[0]
		queue = queue[1:]

		// Second pass: find and remove all edges where the sender is the current sender in the queue
		for i := 0; i < len(list.Edge); i++ {
			if list.Edge[i].Sender == currentSender {
				// Add this receiver to the queue for further processing
				queue = append(queue, list.Edge[i].Receiver)

				// Delete the corresponding storage entry from the datastore
				storageKey, _ := uuid.FromBytes(userlib.Hash([]byte(list.Edge[i].Filename + "-" + list.Edge[i].Receiver))[:16])
				userlib.DatastoreDelete(storageKey)

				// Remove the edge by slicing
				list.Edge = append(list.Edge[:i], list.Edge[i+1:]...)
				i-- // Adjust index after removal
			}
		}
	}

	// Check if any edges were removed
	return initialEdgeCount != len(list.Edge)
}

func UpdateInfo(node *AccessList, fileEncKey, fileMacKey, uuidSrc []byte) error {
	// Construct the storage key for the user
	storageKey, _ := uuid.FromBytes(userlib.Hash([]byte(node.Filename + "-" + node.Username))[:16])

	// Retrieve the user's second encryption key from the keystore
	userEncKey, ok := userlib.KeystoreGet(node.Username + "2")
	if !ok {
		return errors.New(strings.ToTitle("User info not found"))
	}

	// Encrypt the file's keys and UUID source for secure storage
	encryptedFileUUID, err := userlib.PKEEnc(userEncKey, ConcatenateBytes(fileEncKey, fileMacKey, uuidSrc))
	if err != nil {
		return err
	}

	// Generate the MAC for the encrypted file UUID
	macKeySource := strings.Repeat(node.Username+"-", 16)
	macKey, err := userlib.HashKDF([]byte(macKeySource[:16]), []byte("Mac FileUUID"))
	if err != nil {
		return err
	}
	fileUUIDMac, err := userlib.HMACEval(macKey[:16], encryptedFileUUID)
	if err != nil {
		return err
	}

	// Store the encrypted UUID with its MAC in the datastore
	userlib.DatastoreSet(storageKey, ConcatenateBytes(fileUUIDMac, encryptedFileUUID))

	// Update the access information for each edge in the access list
	for i := 0; i < len(node.Edge); i++ {
		edge := node.Edge[i]
		storageKey, _ := uuid.FromBytes(userlib.Hash([]byte(edge.Filename + "-" + edge.Receiver))[:16])

		// Retrieve the receiver's second encryption key from the keystore
		receiverEncKey, ok := userlib.KeystoreGet(edge.Receiver + "2")

		if !ok {
			return errors.New(strings.ToTitle("User info not found"))
		}

		// Encrypt the file keys and UUID source for the receiver
		encryptedFileUUID, err := userlib.PKEEnc(receiverEncKey, ConcatenateBytes(fileEncKey, fileMacKey, uuidSrc))
		if err != nil {
			return err
		}

		// Generate the MAC for the encrypted file UUID
		macKeySource = strings.Repeat(edge.Receiver+"-", 16)
		macKey, err = userlib.HashKDF([]byte(macKeySource[:16]), []byte("Mac FileUUID"))
		if err != nil {
			return err
		}
		fileUUIDMac, err = userlib.HMACEval(macKey[:16], encryptedFileUUID)
		if err != nil {
			return err
		}

		// Store the encrypted UUID with its MAC in the datastore
		userlib.DatastoreSet(storageKey, ConcatenateBytes(fileUUIDMac, encryptedFileUUID))
	}

	return nil
}

func (userdata *User) RevokeAccess(filename string, recipientUsername string) error {
	// Retrieve file metadata and UUID
	file, oldFileUUID, _, _, _, err := getPointer(filename, userdata)
	if filename == "" {
		return errors.New("filename cannot be empty")
	}
	if err != nil {
		return errors.New("revoke access failed: file does not exist or user has no access")
	}

	// Retrieve the access list for the file
	accessList, err := GetAccessList(file)
	if err != nil {
		return err
	}

	// Attempt to delete access for the specified recipient
	if !DeleteAccess(&accessList, recipientUsername) {
		inviteLinkUUID, _ := uuid.FromBytes(userlib.Hash([]byte(filename + "-" + userdata.Username + "-" + recipientUsername))[:16])
		userlib.DatastoreDelete(inviteLinkUUID)
		return nil
	}

	// Generate new encryption and MAC keys for the file, along with a new UUID
	fileEncKey := userlib.RandomBytes(16)
	fileMacKey := userlib.RandomBytes(16)
	uuidSrc := userlib.RandomBytes(16)
	fileUUID, _ := uuid.FromBytes(uuidSrc)
	for _, ok := userlib.DatastoreGet(fileUUID); ok; _, ok = userlib.DatastoreGet(fileUUID) {
		uuidSrc = userlib.RandomBytes(16)
		fileUUID, _ = uuid.FromBytes(uuidSrc)
	}

	// Generate new encryption and MAC keys for the file content
	fileContentEncKey, err := userlib.HashKDF(fileEncKey, []byte("encrypt file content"))
	if err != nil {
		return err
	}
	fileContentMacKey, err := userlib.HashKDF(fileMacKey, []byte("mac file content"))
	if err != nil {
		return err
	}
	fileContentEncKey = fileContentEncKey[:16]
	fileContentMacKey = fileContentMacKey[:16]

	// Re-encrypt the file content
	var oldContent []byte
	currentBlock := file.FileHead
	for {
		val, ok := userlib.DatastoreGet(currentBlock)
		if !ok {
			break
		}

		contentMac, nextSrc, encryptedContent := val[:64], val[64:80], val[80:]
		calculatedMac, err := userlib.HMACEval(file.FileContentMacKey, val[64:])
		if err != nil || !userlib.HMACEqual(calculatedMac, contentMac) {
			return errors.New(strings.ToTitle("File content tampered"))
		}
		decryptedContent := userlib.SymDec(file.FileContentEncKey, encryptedContent)
		oldContent = ConcatenateBytes(oldContent, decryptedContent)
		userlib.DatastoreDelete(currentBlock)

		currentBlock, err = uuid.FromBytes(nextSrc)
		if err != nil {
			return err
		}
	}

	// Encrypt the file content again and update the file head and tail pointers
	file.FileHead, file.FileTail, err = EncryptAndStoreFile(oldContent, fileContentEncKey, fileContentMacKey)
	if err != nil {
		return err
	}

	// Create a new access list UUID and serialize it
	accessListData, err := json.Marshal(accessList)
	if err != nil {
		return err
	}
	accessListUUID := uuid.New()
	if err := MarshObject(accessListUUID, accessListData, fileContentEncKey, fileContentMacKey); err != nil {
		return err
	}

	// Update file metadata with new access list UUID and encryption/MAC keys
	file.AccessListUUID = accessListUUID
	file.FileContentEncKey = fileContentEncKey
	file.FileContentMacKey = fileContentMacKey
	userlib.DatastoreDelete(oldFileUUID)

	// Serialize and store the updated file metadata
	updatedFileData, err := json.Marshal(file)
	if err != nil {
		return err
	}
	if err := MarshObject(fileUUID, updatedFileData, fileEncKey, fileMacKey); err != nil {
		return err
	}

	// Update access information for users
	UpdateInfo(&accessList, fileEncKey, fileMacKey, uuidSrc)

	return nil
}

func ConcatenateBytes(pBytes ...[]byte) []byte {
	var buffer bytes.Buffer
	for index := 0; index < len(pBytes); index++ {
		buffer.Write(pBytes[index])
	}
	return buffer.Bytes()
}

func EncryptAndStoreFile(content []byte, encKey, macKey []byte) (headptr, tailptr userlib.UUID, err error) {
	var (
		now          = uuid.New() // Initialize the current UUID
		isFirstBlock = true       // Flag to identify the first block
	)

	// Split the content into 256-byte blocks
	contentBlocks := splitContentIntoBlocks(content, 256)

	// Iterate through each content block
	for _, block := range contentBlocks {
		// Generate a unique UUID for the next block
		nxt, nxtSrc, err := generateUniqueUUID()
		if err != nil {
			return uuid.Nil, uuid.Nil, err
		}

		// Process the current block with encryption and MAC, and prepare it for storage
		encryptedBlock, err := processBlock(block, encKey, macKey, nxtSrc)
		if err != nil {
			return uuid.Nil, uuid.Nil, err
		}

		// Store the encrypted block in the datastore
		userlib.DatastoreSet(now, encryptedBlock)

		// Set head pointer to the first block's UUID
		if isFirstBlock {
			headptr = now
			isFirstBlock = false
		}

		// Set tail pointer to the last block's UUID
		if isLastBlock(content, block) {
			tailptr = now
		}

		// Update 'now' to point to the next block UUID
		now = nxt
	}
	return headptr, tailptr, nil
}

// Splits content into blocks of specified size.
func splitContentIntoBlocks(content []byte, blockSize int) [][]byte {
	var blocks [][]byte

	// Iterate through the content in increments of blockSize
	for i := 0; i < len(content); i += blockSize {
		// Calculate the endpoint of the current block, ensuring it doesn't exceed content length
		end := min(i+blockSize, len(content))

		// Append the sliced block to the blocks slice
		blocks = append(blocks, content[i:end])
	}

	// Return the slice of content blocks
	return blocks
}

// Checks if the current block is the last block in the content.
func isLastBlock(content []byte, currentBlock []byte) bool {
	// Returns true if the length of content is less than or equal to the current block length
	return len(content) <= len(currentBlock)
}

// Encrypts and prepares the block for storage by adding encryption and MAC.
func processBlock(block, encKey, macKey, nxtSrc []byte) ([]byte, error) {
	// Encrypts the content block using symmetric encryption with a random initialization vector
	contentEnc := userlib.SymEnc(encKey, userlib.RandomBytes(16), block)

	// Calculates the MAC to ensure data integrity and authenticity
	contentMac, err := userlib.HMACEval(macKey, ConcatenateBytes(nxtSrc, contentEnc))
	if err != nil {
		return nil, err
	}

	// Combines the MAC, next block's UUID source, and encrypted content for storage
	return ConcatenateBytes(contentMac, nxtSrc, contentEnc), nil
}

// Helper function to generate a unique UUID that does not exist in the datastore.
func generateUniqueUUID() (userlib.UUID, []byte, error) {
	for {
		// Generates a random 16-byte source for the UUID
		nxtSrc := userlib.RandomBytes(16)

		// Creates a UUID from the random bytes
		nxt, err := uuid.FromBytes(nxtSrc)
		if err != nil {
			return uuid.Nil, nil, err
		}

		// Checks if the UUID already exists in the datastore
		if _, exists := userlib.DatastoreGet(nxt); !exists {
			// Returns the UUID and its source if unique
			return nxt, nxtSrc, nil
		}
	}
}

// Returns the smaller of two integers.
func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}
