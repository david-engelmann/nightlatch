class Nightlatch < Formula
  desc "Encrypted capability secrets broker for autonomous agents"
  homepage "https://david-engelmann.github.io/nightlatch/"
  license "MIT"

  on_macos do
    on_arm do
      url "https://github.com/david-engelmann/nightlatch/releases/download/v0.5.0/nightlatch-v0.5.0-aarch64-apple-darwin.tar.gz"
      sha256 "PLACEHOLDER_SHA256_AARCH64_APPLE_DARWIN"
    end
    on_intel do
      url "https://github.com/david-engelmann/nightlatch/releases/download/v0.5.0/nightlatch-v0.5.0-x86_64-apple-darwin.tar.gz"
      sha256 "PLACEHOLDER_SHA256_X86_64_APPLE_DARWIN"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/david-engelmann/nightlatch/releases/download/v0.5.0/nightlatch-v0.5.0-aarch64-unknown-linux-gnu.tar.gz"
      sha256 "PLACEHOLDER_SHA256_AARCH64_UNKNOWN_LINUX_GNU"
    end
    on_intel do
      url "https://github.com/david-engelmann/nightlatch/releases/download/v0.5.0/nightlatch-v0.5.0-x86_64-unknown-linux-gnu.tar.gz"
      sha256 "PLACEHOLDER_SHA256_X86_64_UNKNOWN_LINUX_GNU"
    end
  end

  def install
    bin.install "nightlatch"
  end

  test do
    assert_match "nightlatch #{version}", shell_output("#{bin}/nightlatch --version")
  end
end
