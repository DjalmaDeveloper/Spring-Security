package dio.spring_security.config;

import dio.spring_security.model.User;
import dio.spring_security.repository.UserRepository;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.core.userdetails.UsernameNotFoundException;
import org.springframework.stereotype.Service;

import java.util.HashSet;
import java.util.Set;

@Service
public class SecurityDatabaseService implements UserDetailsService {
    @Autowired
    private UserRepository userRepository;
    @Override
    public UserDetails loadUserByUsername(String username) throws UsernameNotFoundException { // Retorna uma classe/interface UserDetailsService
        User userEntity = userRepository.findByUsername(username); // Interagindo no banco de dados para retornar um usuário pelo Username
        if (userEntity == null){ // Verificando se o Usuário existe
            throw new UsernameNotFoundException(username);
        }
        Set<GrantedAuthority> authorities = new HashSet<GrantedAuthority>();
        userEntity.getRoles().forEach(role -> { // A verificação da existência do User gera um Authority, cuja role é verificada
            authorities.add(new SimpleGrantedAuthority(("ROLE_" + role)));
        });
        UserDetails user = new org.springframework.security.core.userdetails.User(userEntity.getUsername(),
                userEntity.getPassword(),
        authorities);
        return user;
    }
}
