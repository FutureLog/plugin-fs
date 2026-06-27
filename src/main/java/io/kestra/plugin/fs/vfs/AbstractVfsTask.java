package io.kestra.plugin.fs.vfs;

import com.jcraft.jsch.JSchException;
import io.kestra.core.exceptions.IllegalVariableEvaluationException;
import io.kestra.core.models.property.Property;
import io.kestra.core.models.tasks.Task;
import io.kestra.core.runners.RunContext;
import io.swagger.v3.oas.annotations.media.Schema;
import jakarta.validation.constraints.NotNull;
import lombok.*;
import lombok.experimental.SuperBuilder;
import org.apache.commons.vfs2.FileSystemOptions;

import java.io.IOException;
import java.net.URI;
import java.net.URISyntaxException;
import io.kestra.core.models.annotations.PluginProperty;

@SuperBuilder(toBuilder = true)
@ToString
@EqualsAndHashCode
@Getter
@NoArgsConstructor
public abstract class AbstractVfsTask extends Task implements AbstractVfsInterface {
    protected Property<String> host;
    protected Property<String> username;
    protected Property<String> password;

    @Builder.Default
    @Schema(
        title = "Enable the RSA/SHA1 algorithm (disabled by default)"
    )
    @NotNull
    @PluginProperty(group = "main")
    private Property<Boolean> enableSshRsa1 = Property.ofValue(false);

    protected abstract FileSystemOptions fsOptions(RunContext runContext) throws IllegalVariableEvaluationException, IOException;

    protected abstract String scheme();

    // enableSshRsa1 is consumed where the connection is actually built (SFTP: SftpService.fsOptions),
    // so it can be scoped per-connection rather than mutating global JSch state.
    protected URI uri(RunContext runContext, String filepath) throws IllegalVariableEvaluationException, URISyntaxException, JSchException {
        return VfsService.uri(runContext,
            this.scheme(),
            runContext.render(this.host).as(String.class).orElse(null),
            runContext.render(this.getPort()).as(String.class).orElse(null),
            runContext.render(this.username).as(String.class).orElse(null),
            runContext.render(this.password).as(String.class).orElse(null),
            filepath
        );
    }
}
