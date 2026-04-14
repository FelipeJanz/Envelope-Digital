import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.util.Base64;

public class EnvelopeDigital {
    public static void main(String[] args) throws Exception {

        // PASSO 1 - Gerar par de chaves RSA-2048

        System.out.println("=== ENVELOPE DIGITAL ===\n");

        System.out.println("Passo 1: Gerarando par de chaves RSA-2048...");

        //criação das chaves (pede para o java uma "fábrica" de chaves com o algoritimo RSA )
        KeyPairGenerator rsaGen = KeyPairGenerator.getInstance("RSA");
        //Define que as chaves serão de 2048 bits
        rsaGen.initialize(2048);
        //Gera o par de chaves com o rsaGen ligadas uma com a outra
        KeyPair parDeChaves = rsaGen.generateKeyPair();

        //Varíaveis de ambas as chaves
        PublicKey chavePublica = parDeChaves.getPublic();
        PrivateKey chavePrivada = parDeChaves.getPrivate();

        System.out.println("Par de chaves RSA gerado com sucesso!");


        // PASSO 2 - Gerar chave AES-256

        System.out.println("\nPasso 2: Gerando chave AES-256...");

        //Cria uma "fabrica" de chaves simetricas
        KeyGenerator aesGen = KeyGenerator.getInstance("AES");
        //Delimita o limite de bits
        aesGen.init(256);
        //Gera a chave rápida descartável que crifa a mensagem
        SecretKey chaveAES = aesGen.generateKey();

        System.out.println("Chave AES-256 gerada com sucesso!");

        // PASSO 3 - Cifrar mensagem com AES-GCM

        System.out.println("\nPasso 3: Cifrando mensagem com AES-GCM...");

        //Varíavel da mensagem secreta protegida por AES e RSA
        String mensagemOriginal = "Envelope digital";
        System.out.println("Mensagem original: " + mensagemOriginal);

        //cria o cifrador no modo GCM
        Cipher aesCifrador = Cipher.getInstance("AES/GCM/NoPadding");
        //prepara pra cifrar com a chave AES feita no passo 2
        aesCifrador.init(Cipher.ENCRYPT_MODE, chaveAES);

        //Cria um número aleatório e único. O iv é combinado com a chave e a mensagem para sempre gerar
        //um resultado diferente no final. Ele não precisa ser secreto, porém deve ser único
        //Ele é guardado na variável pois precisa dele para a decifrar a mensagem de volta
        byte[] iv = aesCifrador.getIV();

        //executa a cifragem e retorna os bytes cifrados
        byte[] mensagemCifrada = aesCifrador.doFinal(mensagemOriginal.getBytes());

        System.out.println("Mensagem cifrada com sucesso!");
        System.out.println("IV gerado: " + Base64.getEncoder().encodeToString(iv));

        // PASSO 4 - Cifrar a chave AES com RSA (chave pública)

        System.out.println("\nPasso 4: Trancando a chave AES com a chave publica RSA...");

        //cria o cifrador rsa
        Cipher rsaCifrador = Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding");
        //prepara para cifrar usando a chave pública
        rsaCifrador.init(Cipher.ENCRYPT_MODE, chavePublica);

        //extrai os bytes brutos da chave AES, pois o RSA só trabalha com bytes e não com objetos Java
        byte[] bytesDaChaveAES = chaveAES.getEncoded();
        //executa a cifragem da chave AES
        byte[] chaveAESTrancada = rsaCifrador.doFinal(bytesDaChaveAES);

        System.out.println("Chave AES trancada com sucesso!");
        System.out.println("Chave trancada: " + Base64.getEncoder().encodeToString(chaveAESTrancada).substring(0, 50) + "...");


        // PASSO 5 - Destinatário decifra tudo

        System.out.println("\nPasso 5: Destinatario destrancando a chave AES com a chave privada RSA...");

        //Usa a chave privada para destrancar
        Cipher rsaDecifrador = Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding");
        //recupera os bytes brutos da chave AES
        rsaDecifrador.init(Cipher.DECRYPT_MODE, chavePrivada);

        //bytes da chave AES
        byte[] bytesDaChaveAESDestrancada = rsaDecifrador.doFinal(chaveAESTrancada);

        //reconstroi a chave AES a partir do bytes
        SecretKey chaveAESReconstruida = new SecretKeySpec(bytesDaChaveAESDestrancada, "AES");

        System.out.println("Chave AES recuperada com sucesso!");
        System.out.println("\nPasso 5: Decifrando a mensagem com a chave AES recuperada...");

        //
        Cipher aesDecifrador = Cipher.getInstance("AES/GCM/NoPadding");

        //Informa o IV que foi usado para a cifragem para reverter
        GCMParameterSpec gcmSpec = new GCMParameterSpec(128, iv);
        //decifra a mensagem e retorna os bytes originais
        aesDecifrador.init(Cipher.DECRYPT_MODE, chaveAESReconstruida, gcmSpec);

        //pega os bytes da mensagem cifrada e reconstroi na mensagem original
        byte[] mensagemDecifrada = aesDecifrador.doFinal(mensagemCifrada);
        //Mensagem totalmente decifrada
        String mensagemFinal = new String(mensagemDecifrada);

        System.out.println("\n=== SUCESSO! ===");
        System.out.println("Mensagem decifrada: " + mensagemFinal);

    }
}