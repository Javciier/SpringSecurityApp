package com.app;

import com.app.persistence.entity.PermissionEntity;
import com.app.persistence.entity.RoleEntity;
import com.app.persistence.entity.UserEntity;
import com.app.persistence.repository.UserRepository;
import com.app.util.RoleEnum;
import org.springframework.boot.CommandLineRunner;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.context.annotation.Bean;

import java.util.List;
import java.util.Set;

@SpringBootApplication
public class SpringSecurityAppApplication {

    public static void main(String[] args) {
        SpringApplication.run(SpringSecurityAppApplication.class, args);
    }

    @Bean
    CommandLineRunner init(UserRepository userRepository) {
        return args -> {
            PermissionEntity createPermission = PermissionEntity.builder()
                    .name("CREATE")
                    .build();

            PermissionEntity readPermission = PermissionEntity.builder()
                    .name("READ")
                    .build();


            PermissionEntity refactorPermission = PermissionEntity.builder()
                    .name("REFACTOR")
                    .build();

            RoleEntity adminRole = RoleEntity.builder()
                    .role(RoleEnum.ADMIN)
                    .permissions(Set.of(createPermission, readPermission))
                    .build();

            RoleEntity devRole = RoleEntity.builder()
                    .role(RoleEnum.DEVELOPER)
                    .permissions(Set.of(refactorPermission))
                    .build();

            UserEntity user = UserEntity.builder()
                    .username("javy")
                    .password("$2a$10$Lw8sMjEz8AnlP9nhmcYRjO0AfRN10gJ7b62JCKT9TjaqB9F94X1Q.")
                    .isEnabled(true)
                    .accountNonExpired(true)
                    .accountNonLocked(true)
                    .credentialsNonExpired(true)
                    .roles(Set.of(adminRole, devRole))
                    .build();

            UserEntity user2 = UserEntity.builder()
                    .username("daniel")
                    .password("$2a$10$Lw8sMjEz8AnlP9nhmcYRjO0AfRN10gJ7b62JCKT9TjaqB9F94X1Q.")
                    .isEnabled(true)
                    .accountNonExpired(true)
                    .accountNonLocked(true)
                    .credentialsNonExpired(true)
                    .roles(Set.of(devRole))
                    .build();

            userRepository.saveAll(List.of(user, user2));
        };
    }
}
