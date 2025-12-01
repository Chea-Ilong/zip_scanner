#!/usr/bin/env python3
"""
Advanced ZIP Scanner with Content Analysis
Detects suspicious files and content patterns
"""

import zipfile
import os


class AdvancedZipScanner:
    """Advanced ZIP file scanner with threat detection"""
    
    def __init__(self):
        # Define suspicious file extensions
        self.suspicious_extensions = {
            '.exe': 'Windows Executable',
            '.bat': 'Batch Script',
            '.cmd': 'Command Script',
            '.js': 'JavaScript File',
            '.vbs': 'VBScript File',
            '.ps1': 'PowerShell Script',
            '.scr': 'Screensaver (often malware)',
            '.com': 'DOS Executable',
            '.pif': 'Program Information File',
            '.msi': 'Windows Installer',
            '.jar': 'Java Archive',
            '.app': 'macOS Application',
            '.sh': 'Shell Script',
            '.py': 'Python Script',
            '.rb': 'Ruby Script',
            '.pl': 'Perl Script',
            '.dll': 'Dynamic Link Library',
            '.sys': 'System File',
            '.vbe': 'VBScript Encoded',
            '.jse': 'JavaScript Encoded',
            '.wsf': 'Windows Script File',
            '.hta': 'HTML Application',
        }
    
    def inspect_zip(self, zip_path):
        """
        Inspect ZIP file for suspicious content
        
        Returns:
            dict: {
                'valid': bool,
                'total_files': int,
                'suspicious': list of dict with {filename, type, size},
                'safe': list of filenames,
                'content_warnings': dict of filename -> list of warnings,
                'error': str or None
            }
        """
        results = {
            'valid': False,
            'total_files': 0,
            'suspicious': [],
            'safe': [],
            'content_warnings': {},
            'error': None
        }
        
        # Check if valid ZIP
        if not zipfile.is_zipfile(zip_path):
            results['error'] = "Not a valid ZIP file!"
            return results
        
        results['valid'] = True
        
        try:
            with zipfile.ZipFile(zip_path, 'r') as z:
                file_list = z.namelist()
                results['total_files'] = len(file_list)
                
                # Categorize files
                for filename in file_list:
                    ext = os.path.splitext(filename)[1].lower()
                    
                    # Get file info
                    file_info = z.getinfo(filename)
                    file_size = file_info.file_size
                    
                    if ext in self.suspicious_extensions:
                        # Suspicious file found
                        results['suspicious'].append({
                            'filename': filename,
                            'type': self.suspicious_extensions[ext],
                            'size': file_size
                        })
                        
                        # Add content warnings
                        warnings = self._analyze_filename(filename, ext)
                        if warnings:
                            results['content_warnings'][filename] = warnings
                    else:
                        # Safe file
                        results['safe'].append(filename)
        
        except Exception as e:
            results['error'] = str(e)
        
        return results
    
    def _analyze_filename(self, filename, ext):
        """Analyze filename for additional warning patterns"""
        warnings = []
        
        filename_lower = filename.lower()
        
        # Check for common malware patterns
        suspicious_patterns = [
            ('invoice', 'Commonly used in phishing attacks'),
            ('payment', 'Often used to trick users'),
            ('urgent', 'Social engineering tactic'),
            ('update', 'Fake software updates'),
            ('security', 'Impersonating security software'),
            ('password', 'Credential theft attempt'),
            ('admin', 'Administrative privilege escalation'),
            ('crack', 'Software piracy/malware'),
            ('keygen', 'License key generator - often malware'),
            ('patch', 'Unauthorized modifications'),
        ]
        
        for pattern, warning in suspicious_patterns:
            if pattern in filename_lower:
                warnings.append(warning)
        
        # Check for double extensions (e.g., document.pdf.exe)
        parts = filename.split('.')
        if len(parts) > 2:
            warnings.append('Double extension detected - may hide true file type')
        
        # Check for hidden extensions
        if ext in ['.exe', '.scr', '.com'] and len(parts) > 2:
            warnings.append('⚠️ HIGH RISK: Executable masquerading as another file type')
        
        return warnings


def main():
    """Test the scanner"""
    import sys
    
    if len(sys.argv) < 2:
        print("Usage: python advanced_zip_scanner.py <zipfile>")
        sys.exit(1)
    
    scanner = AdvancedZipScanner()
    results = scanner.inspect_zip(sys.argv[1])
    
    print("\n" + "=" * 70)
    print("ZIP SECURITY SCAN RESULTS")
    print("=" * 70)
    
    if results['error']:
        print(f"\n❌ ERROR: {results['error']}")
    else:
        print(f"\n📊 Total Files: {results['total_files']}")
        print(f"⚠️  Suspicious: {len(results['suspicious'])}")
        print(f"✅ Safe: {len(results['safe'])}")
        
        if results['suspicious']:
            print("\n⚠️  SUSPICIOUS FILES:")
            for item in results['suspicious']:
                print(f"\n  ❗ {item['filename']}")
                print(f"     Type: {item['type']}")
                print(f"     Size: {item['size']} bytes")
                
                if item['filename'] in results['content_warnings']:
                    print(f"     Warnings:")
                    for warning in results['content_warnings'][item['filename']]:
                        print(f"       • {warning}")
        
        if results['safe']:
            print(f"\n✅ SAFE FILES ({len(results['safe'])}):")
            for filename in results['safe'][:10]:  # Show first 10
                print(f"  ✓ {filename}")
            
            if len(results['safe']) > 10:
                print(f"  ... and {len(results['safe']) - 10} more")
    
    print("\n" + "=" * 70)


if __name__ == "__main__":
    main()
