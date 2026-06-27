package io.kestra.plugin.fs.sftp;

import com.jcraft.jsch.JSch;
import com.jcraft.jsch.OpenSSHConfig;
import io.kestra.core.exceptions.IllegalVariableEvaluationException;
import io.kestra.core.runners.RunContext;
import org.apache.commons.vfs2.FileSystemOptions;
import org.apache.commons.vfs2.provider.sftp.IdentityInfo;
import org.apache.commons.vfs2.provider.sftp.SftpFileSystemConfigBuilder;

import java.io.File;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.time.Duration;

public abstract class SftpService {
    @SuppressWarnings("deprecation") // Required for backward compatibility with deprecated proxy properties
    public static FileSystemOptions fsOptions(RunContext runContext, SftpInterface sftpInterface) throws IOException, IllegalVariableEvaluationException {
        SftpFileSystemConfigBuilder instance = SftpFileSystemConfigBuilder.getInstance();

        FileSystemOptions options = new FileSystemOptions();

        instance.setStrictHostKeyChecking(options, "no");
        instance.setUserDirIsRoot(options, runContext.render(sftpInterface.getRootDir()).as(Boolean.class).orElse(false));

        instance.setSessionTimeout(options, Duration.ofSeconds(10));
        // see https://issues.apache.org/jira/browse/VFS-766
        instance.setDisableDetectExecChannel(options, true);

        if (sftpInterface.getProxyType() != null && (sftpInterface.getProxyAddress() != null || sftpInterface.getProxyHost() != null)) {
            // Use proxyAddress if available, otherwise fall back to deprecated proxyHost
            if (sftpInterface.getProxyAddress() != null) {
                instance.setProxyHost(options, runContext.render(sftpInterface.getProxyAddress()).as(String.class).orElseThrow());
            } else if (sftpInterface.getProxyHost() != null) {
                instance.setProxyHost(options, runContext.render(sftpInterface.getProxyHost()).as(String.class).orElseThrow());
            }

            if (sftpInterface.getProxyPassword() != null) {
                instance.setProxyPassword(options, runContext.render(sftpInterface.getProxyPassword()).as(String.class).orElseThrow());
            }

            if (sftpInterface.getProxyPort() != null) {
                instance.setProxyPort(options, Integer.parseInt(runContext.render(sftpInterface.getProxyPort()).as(String.class).orElseThrow()));
            }

            // Use proxyUsername if available, otherwise fall back to deprecated proxyUser
            if (sftpInterface.getProxyUsername() != null) {
                instance.setProxyUser(options, runContext.render(sftpInterface.getProxyUsername()).as(String.class).orElseThrow());
            } else if (sftpInterface.getProxyUser() != null) {
                instance.setProxyUser(options, runContext.render(sftpInterface.getProxyUser()).as(String.class).orElseThrow());
            }

            if (sftpInterface.getProxyType() != null) {
                switch (runContext.render(sftpInterface.getProxyType()).as(String.class).orElseThrow()) {
                    case "SOCKS5":
                        instance.setProxyType(options, SftpFileSystemConfigBuilder.PROXY_SOCKS5);
                        break;
                    case "STREAM":
                        instance.setProxyType(options, SftpFileSystemConfigBuilder.PROXY_STREAM);
                        break;
                    case "HTTP":
                        instance.setProxyType(options, SftpFileSystemConfigBuilder.PROXY_HTTP);
                        break;
                }
            }
        }

        if (sftpInterface.getKeyfile() != null) {
            instance.setPreferredAuthentications(options, "publickey");

            File sftpKey = runContext.workingDir().createTempFile(
                runContext.render(sftpInterface.getKeyfile()).as(String.class).orElseThrow()
                    .getBytes(StandardCharsets.UTF_8)
            ).toFile();

            IdentityInfo identityInfo;
            if (sftpInterface.getPassphrase() != null) {
                identityInfo = new IdentityInfo(sftpKey, runContext.render(sftpInterface.getPassphrase()).as(String.class).orElseThrow()
                    .getBytes());
            } else {
                identityInfo = new IdentityInfo(sftpKey);
            }

            instance.setIdentityProvider(options, identityInfo);
        } else {
            instance.setPreferredAuthentications(options, "password");
        }

        if (sftpInterface.getKeyExchangeAlgorithm() != null) {
            instance.setKeyExchangeAlgorithm(options, runContext.render(sftpInterface.getKeyExchangeAlgorithm()).as(String.class).orElseThrow());
        }

        // Legacy ssh-rsa (RSA/SHA1) host-key support, scoped to THIS connection.
        // VFS opens the JSch session itself and exposes no per-connection server_host_key setter,
        // but it does honour a per-FileSystemOptions OpenSSH-config ConfigRepository, and JSch maps
        // HostKeyAlgorithms -> server_host_key. So we add ssh-rsa for this connection only — no
        // global JSch mutation, no JVM-wide stickiness. (We read the current defaults and append
        // rather than relying on the OpenSSH "+algo" syntax.)
        if (Boolean.TRUE.equals(runContext.render(sftpInterface.getEnableSshRsa1()).as(Boolean.class).orElse(false))) {
            runContext.logger().info("RSA/SHA1 (ssh-rsa) host-key algorithm enabled for this connection; SHA1 is weak — use only for legacy servers.");
            StringBuilder sshConfig = new StringBuilder("Host *\n")
                .append("  HostKeyAlgorithms ").append(appendSshRsa(JSch.getConfig("server_host_key"))).append("\n");
            String pubKeyAlgos = JSch.getConfig("PubkeyAcceptedAlgorithms");
            if (pubKeyAlgos != null && !pubKeyAlgos.isBlank()) {
                sshConfig.append("  PubkeyAcceptedAlgorithms ").append(appendSshRsa(pubKeyAlgos)).append("\n");
            }
            instance.setConfigRepository(options, OpenSSHConfig.parse(sshConfig.toString()));
        }

        return options;
    }

    private static String appendSshRsa(String algorithms) {
        if (algorithms == null || algorithms.isBlank()) {
            return "ssh-rsa";
        }
        return algorithms.contains("ssh-rsa") ? algorithms : algorithms + ",ssh-rsa";
    }
}
