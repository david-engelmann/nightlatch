class Nightlatch < Formula
  desc "Encrypted capability secrets broker for autonomous agents"
  homepage "https://david-engelmann.github.io/nightlatch/"
  version "0.4.0"
  license "MIT"

  on_macos do
    on_arm do
      url "https://github.com/david-engelmann/nightlatch/releases/download/v0.4.0/nightlatch-v0.4.0-aarch64-apple-darwin.tar.gz"
      sha256 "6678917769a07103bd6362912529ad0421902ba54a5d6572223adb7043d776eb"
    end
    on_intel do
      url "https://github.com/david-engelmann/nightlatch/releases/download/v0.4.0/nightlatch-v0.4.0-x86_64-apple-darwin.tar.gz"
      sha256 "0c199fda6bfb877ad2375e4d0bddac0c397af982d5a1cc4dd8e35cc6ea8a8322"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/david-engelmann/nightlatch/releases/download/v0.4.0/nightlatch-v0.4.0-aarch64-unknown-linux-gnu.tar.gz"
      sha256 "6d354721c8a9fab17fa34c7a4db9642843e951d57a7a7721431fea517f6d8fbe"
    end
    on_intel do
      url "https://github.com/david-engelmann/nightlatch/releases/download/v0.4.0/nightlatch-v0.4.0-x86_64-unknown-linux-gnu.tar.gz"
      sha256 "58a1326853668f83dda7644248d0e1e9c07013e8b9f62cb163525893e80b715c"
    end
  end

  def install
    bin.install "nightlatch"
  end

  test do
    assert_match "nightlatch #{version}", shell_output("#{bin}/nightlatch --version")
  end
end
