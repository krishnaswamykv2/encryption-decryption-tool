import { useState, useRef } from 'react'
import './App.css'

function App() {
  const [password, setPassword] = useState('')
  const [selectedFile, setSelectedFile] = useState<File | null>(null)
  const [isProcessing, setIsProcessing] = useState(false)
  const fileInputRef = useRef<HTMLInputElement>(null)

  const handleFileSelect = (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0]
    if (file) {
      setSelectedFile(file)
    }
  }

  const deriveKey = async (password: string, salt: Uint8Array) => {
    const encoder = new TextEncoder()
    const passwordKey = await crypto.subtle.importKey(
      'raw',
      encoder.encode(password),
      'PBKDF2',
      false,
      ['deriveBits', 'deriveKey']
    )

    return crypto.subtle.deriveKey(
      {
        name: 'PBKDF2',
        salt: salt,
        iterations: 100000,
        hash: 'SHA-256'
      },
      passwordKey,
      { name: 'AES-GCM', length: 256 },
      false,
      ['encrypt', 'decrypt']
    )
  }

  const encryptFile = async () => {
    if (!selectedFile || !password) {
      alert('Please select a file and enter a password')
      return
    }

    setIsProcessing(true)
    try {
      const fileData = await selectedFile.arrayBuffer()
      const salt = crypto.getRandomValues(new Uint8Array(16))
      const iv = crypto.getRandomValues(new Uint8Array(12))
      const key = await deriveKey(password, salt)

      const encryptedData = await crypto.subtle.encrypt(
        { name: 'AES-GCM', iv: iv },
        key,
        fileData
      )

      const combinedData = new Uint8Array(salt.length + iv.length + encryptedData.byteLength)
      combinedData.set(salt, 0)
      combinedData.set(iv, salt.length)
      combinedData.set(new Uint8Array(encryptedData), salt.length + iv.length)

      const blob = new Blob([combinedData], { type: 'application/octet-stream' })
      const url = URL.createObjectURL(blob)
      const a = document.createElement('a')
      a.href = url
      a.download = `${selectedFile.name}.encrypted`
      a.click()
      URL.revokeObjectURL(url)

      alert('File encrypted successfully!')
    } catch (error) {
      alert(`Encryption failed: ${error}`)
    } finally {
      setIsProcessing(false)
    }
  }

  const decryptFile = async () => {
    if (!selectedFile || !password) {
      alert('Please select an encrypted file and enter the password')
      return
    }

    setIsProcessing(true)
    try {
      const fileData = await selectedFile.arrayBuffer()
      const dataArray = new Uint8Array(fileData)
      
      const salt = dataArray.slice(0, 16)
      const iv = dataArray.slice(16, 28)
      const encryptedData = dataArray.slice(28)
      
      const key = await deriveKey(password, salt)

      const decryptedData = await crypto.subtle.decrypt(
        { name: 'AES-GCM', iv: iv },
        key,
        encryptedData
      )

      const blob = new Blob([decryptedData], { type: 'application/octet-stream' })
      const url = URL.createObjectURL(blob)
      const a = document.createElement('a')
      a.href = url
      a.download = selectedFile.name.replace('.encrypted', '')
      a.click()
      URL.revokeObjectURL(url)

      alert('File decrypted successfully!')
    } catch (error) {
      alert(`Decryption failed: ${error}`)
    } finally {
      setIsProcessing(false)
    }
  }

  return (
    <div className="app">
      <h1>File Encryption & Decryption</h1>
      <p>Encrypt and decrypt files using AES-256-GCM encryption</p>

      <div className="file-input-section">
        <input
          ref={fileInputRef}
          type="file"
          onChange={handleFileSelect}
          style={{ display: 'none' }}
        />
        <button onClick={() => fileInputRef.current?.click()}>
          Select File
        </button>
        {selectedFile && <p>Selected: {selectedFile.name}</p>}
      </div>

      <div className="password-section">
        <input
          type="password"
          placeholder="Enter password"
          value={password}
          onChange={(e) => setPassword(e.target.value)}
        />
      </div>

      <div className="action-buttons">
        <button 
          onClick={encryptFile} 
          disabled={isProcessing || !selectedFile || !password}
        >
          {isProcessing ? 'Processing...' : 'Encrypt File'}
        </button>
        <button 
          onClick={decryptFile} 
          disabled={isProcessing || !selectedFile || !password}
        >
          {isProcessing ? 'Processing...' : 'Decrypt File'}
        </button>
      </div>
    </div>
  )
}

export default App
